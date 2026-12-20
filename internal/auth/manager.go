// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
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
}

// DefaultSettings returns the defaults of the config reference.
func DefaultSettings() Settings {
	return Settings{
		LocalAccounts:        true,
		TokenExpiry:          90 * day,
		TokenMaxExpiry:       365 * day,
		TokenRotationOverlap: 24 * time.Hour,
		PasswordMinLength:    minPasswordFloor,
	}
}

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
		return fmt.Errorf("auth.password_min_length is %d; it must be %d to %d", s.PasswordMinLength,
			minPasswordFloor, maxPassword)
	}
	return nil
}

// Manager creates and checks accounts and tokens in the store. Every write appends its audit log entry through the
// Auditor in the transaction of the write (decision 0027).
type Manager struct {
	st    *store.Store
	set   Settings
	audit Auditor
	// params are the values of new hashes, and floor the lowest values a stored hash may have; both are the values
	// of decision 0024.
	params HashParams
	floor  HashParams
	// now and random are the clock and crypto/rand; tests replace them.
	now    func() time.Time
	random io.Reader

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
	return &Manager{st: st, set: set, audit: audit, params: defaultParams, floor: defaultParams, now: time.Now,
		random: rand.Reader}, nil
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
