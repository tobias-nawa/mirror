// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

const day = 24 * time.Hour

// Settings are the keys under [auth] of docs/use/config-reference.md that this package reads.
type Settings struct {
	// LocalAccounts is auth.local_accounts. The break-glass admin logs in either way.
	LocalAccounts bool
	// TokenExpiry is auth.token_expiry, the lifetime of a new token when none is given.
	TokenExpiry time.Duration
	// TokenMaxExpiry is auth.token_max_expiry, the longest lifetime a token can get.
	TokenMaxExpiry time.Duration
	// TokenRotationOverlap is auth.token_rotation_overlap, how long a rotated token still works.
	TokenRotationOverlap time.Duration
	// PasswordMinLength is auth.password_min_length.
	PasswordMinLength int
	// MaxSessionAge is auth.max_session_age: a session ends this long after its login, whatever its use.
	MaxSessionAge time.Duration
	// IdleTimeout is auth.idle_timeout: a session ends after this long without a request.
	IdleTimeout time.Duration
}

// DefaultSettings returns the defaults of the config reference.
func DefaultSettings() Settings {
	return Settings{
		LocalAccounts:        true,
		TokenExpiry:          90 * day,
		TokenMaxExpiry:       365 * day,
		TokenRotationOverlap: 24 * time.Hour,
		PasswordMinLength:    minPasswordFloor,
		MaxSessionAge:        12 * time.Hour,
		IdleTimeout:          30 * time.Minute,
	}
}

// Check applies the ranges of the config reference, as NewManager and Reload do. A reload calls it before it puts
// anything in force, so settings that Reload would refuse change nothing.
func (s Settings) Check() error { return s.check() }

// check applies the ranges of the config reference. The config package checks them too; this check keeps a
// caller that builds Settings by hand from opening a default.
func (s Settings) check() error {
	switch {
	case s.TokenMaxExpiry < day || s.TokenMaxExpiry > 365*day:
		return fmt.Errorf("auth.token_max_expiry is %s; it must be 1 to 365 days", s.TokenMaxExpiry)
	case s.TokenExpiry < day || s.TokenExpiry > s.TokenMaxExpiry:
		return fmt.Errorf("auth.token_expiry is %s; it must be 1 day up to auth.token_max_expiry", s.TokenExpiry)
	case s.TokenRotationOverlap < 0 || s.TokenRotationOverlap > 7*day:
		return fmt.Errorf("auth.token_rotation_overlap is %s; it must be 0 to 7 days", s.TokenRotationOverlap)
	case s.PasswordMinLength < minPasswordFloor || s.PasswordMinLength > maxPassword:
		// The value itself is left out: a log line about a password setting holds no value of it.
		return fmt.Errorf("auth.password_min_length must be %d to %d", minPasswordFloor, maxPassword)
	case s.MaxSessionAge < 15*time.Minute || s.MaxSessionAge > 12*time.Hour:
		return fmt.Errorf("auth.max_session_age is %s; it must be 15 minutes to 12 hours", s.MaxSessionAge)
	case s.IdleTimeout < 5*time.Minute || s.IdleTimeout > 30*time.Minute:
		return fmt.Errorf("auth.idle_timeout is %s; it must be 5 to 30 minutes", s.IdleTimeout)
	}
	return nil
}

// Manager creates and checks accounts and tokens in the store. Every write appends its audit log entry through the
// Auditor in the transaction of the write (decision 0027).
type Manager struct {
	st *store.Store
	// set is the settings, which Reload replaces; read it with settings.
	setMu sync.RWMutex
	set   Settings
	audit Auditor
	// params are the values of new hashes, and floor the lowest values a stored hash may have; both are the values
	// of decision 0024.
	params HashParams
	floor  HashParams
	// now and random are the clock and crypto/rand; tests replace them.
	now    func() time.Time
	random io.Reader
	// waits holds the failed logins in a row of each account, node state in memory (decision 0061).
	waits *loginWaits
	// hashing holds one slot for each password check that runs: a check uses one thread and the memory of
	// decision 0024, so checks beyond the threads of the process only wait for a CPU while each holds its memory.
	hashing chan struct{}
	// checked is the seam of tests between the check of a password and its write; nil outside tests.
	checked func()

	dummyOnce sync.Once
	dummy     string
	dummyErr  error
}

// NewManager returns a Manager on st with the settings set, which writes the audit log entry of each change through
// audit. Without an Auditor it refuses to start: no change may exist without its entry.
func NewManager(st *store.Store, set Settings, audit Auditor) (*Manager, error) {
	if st == nil {
		return nil, errors.New("auth: the store is missing")
	}
	if audit == nil {
		return nil, errors.New("auth: the audit log is missing")
	}
	if err := set.check(); err != nil {
		return nil, err
	}
	waits, err := newLoginWaits(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Manager{st: st, set: set, audit: audit, params: defaultParams, floor: defaultParams, now: time.Now,
		random: rand.Reader, waits: waits, hashing: make(chan struct{}, runtime.GOMAXPROCS(0))}, nil
}

// settings returns the settings in force.
func (m *Manager) settings() Settings {
	m.setMu.RLock()
	defer m.setMu.RUnlock()
	return m.set
}

// Reload puts the settings set in force, after the same check as NewManager; settings that fail it change nothing.
// When auth.local_accounts is off, it ends the open sessions of local accounts, with a session.end entry by mirror
// itself.
func (m *Manager) Reload(ctx context.Context, set Settings) error {
	if err := set.check(); err != nil {
		return err
	}
	m.setMu.Lock()
	m.set = set
	m.setMu.Unlock()
	if set.LocalAccounts {
		return nil
	}
	_, err := m.endLocalSessions(ctx)
	return err
}

// hashSlot waits for a free slot of hashing and returns the function that frees it. A context that ends first
// gives ErrUnavailable, so a crowd of logins waits in line and is never let through.
func (m *Manager) hashSlot(ctx context.Context) (func(), error) {
	select {
	case m.hashing <- struct{}{}:
		return func() { <-m.hashing }, nil
	case <-ctx.Done():
		return nil, unavailable(ctx.Err())
	}
}

// burn runs one password check against a hash of no account, so that a login for an unknown user or a user who
// cannot log in with a password costs the same time as one with a wrong password.
func (m *Manager) burn(pw string) {
	m.dummyOnce.Do(func() {
		m.dummy, m.dummyErr = hashPassword(m.random, "mirror has no account with this password", m.params)
	})
	if m.dummyErr == nil {
		_, _, _ = verifyPassword(m.dummy, pw, m.params, m.floor)
	}
}

// unavailable wraps a store error that is not a missing row, so a server answers 503 and never lets the request
// through.
func unavailable(err error) error {
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

// unwritten wraps the error of a write whose audit log entry failed, so a server answers 503 and the cause stays
// open to errors.Is.
func unwritten(err error) error {
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}
