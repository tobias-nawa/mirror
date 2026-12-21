// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// The sizes and limits of a session (docs/concepts/05-roles-and-auth.md, "Sessions" and "Break-glass admin").
const (
	// sessionIDBytes is 256 random bits; OWASP session management asks for at least 128.
	sessionIDBytes = 32
	// sessionIDLen is the length of the id in the cookie: base64url of 32 bytes without padding.
	sessionIDLen = 43
	// breakGlassMaxAge and breakGlassIdle keep the break-glass admin out of daily work.
	breakGlassMaxAge = time.Hour
	breakGlassIdle   = 15 * time.Minute
	// maxUserSessions is the most open sessions of one user: a new login ends the oldest beyond it, so a script that
	// logs in again and again cannot fill the table.
	maxUserSessions = 10
	// seenEvery is how often a request writes the last use of its session: the interval at which the nodes share
	// last uses (decision 0061). The idle timeout then ends a session up to that much early, never late.
	seenEvery = time.Minute
)

var sessionEncoding = base64.RawURLEncoding.Strict()

// SessionID is the id of a session as the cookie carries it. Every way of printing or encoding it writes
// "[redacted]"; Reveal returns the value for the cookie.
type SessionID struct {
	v string
}

// Reveal returns the value, for the Set-Cookie header of the login.
func (s SessionID) Reveal() string { return s.v }

// String returns "[redacted]".
func (SessionID) String() string { return redacted }

// GoString returns "[redacted]".
func (SessionID) GoString() string { return redacted }

// Format writes "[redacted]" for every verb.
func (SessionID) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalJSON writes "[redacted]" as a JSON string.
func (SessionID) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText writes "[redacted]".
func (SessionID) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// LogValue writes "[redacted]" to a log/slog record.
func (SessionID) LogValue() slog.Value { return slog.StringValue(redacted) }

// newSessionID makes a session id from r, which is crypto/rand outside tests, and returns it with the SHA-256 of its
// bytes, the only form the database keeps.
func newSessionID(r io.Reader) (SessionID, [32]byte, error) {
	buf := make([]byte, sessionIDBytes)
	defer clear(buf)
	if _, err := io.ReadFull(r, buf); err != nil {
		return SessionID{}, [32]byte{}, fmt.Errorf("make a session id: read random bytes: %w", err)
	}
	return SessionID{v: sessionEncoding.EncodeToString(buf)}, sha256.Sum256(buf), nil
}

// parseSessionID returns the SHA-256 of the session id v as the browser sent it. It accepts only the exact form
// that newSessionID writes, so one id has one spelling.
func parseSessionID(v string) ([32]byte, bool) {
	if len(v) != sessionIDLen {
		return [32]byte{}, false
	}
	buf, err := sessionEncoding.DecodeString(v)
	if err != nil || len(buf) != sessionIDBytes {
		return [32]byte{}, false
	}
	defer clear(buf)
	return sha256.Sum256(buf), true
}

// sessionRef names a session in lists, commands, and the audit log without its id or the hash the database keeps:
// the first 8 bytes of the SHA-256 of that hash, in hex.
func sessionRef(sum [32]byte) string {
	h := sha256.Sum256(sum[:])
	return hex.EncodeToString(h[:8])
}

// EndReason says why mirror ended a session by itself.
type EndReason string

// The ends of a session that its time decides.
const (
	EndIdle   EndReason = "idle"
	EndMaxAge EndReason = "max-age"
	// EndLocalAccountsOff is the end of a session of a local account while auth.local_accounts is off.
	EndLocalAccountsOff EndReason = "local-accounts-off"
)

// SessionEndedError is the answer to a session that mirror ended by itself: auth.idle_timeout without a request,
// auth.max_session_age after its login, or a local account while auth.local_accounts is off. It wraps
// ErrUnauthenticated.
type SessionEndedError struct {
	Reason EndReason
}

func (e *SessionEndedError) Error() string {
	switch e.Reason {
	case EndIdle:
		return "the session ended: no request for longer than the idle timeout; log in again"
	case EndLocalAccountsOff:
		return "the session ended: local accounts are turned off; log in another way"
	}
	return "the session ended: it reached its longest lifetime; log in again"
}

// Unwrap returns ErrUnauthenticated.
func (e *SessionEndedError) Unwrap() error { return ErrUnauthenticated }

// sessionPort is the port as the sessions table writes it, for the user port and the admin port only.
func sessionPort(p Port) (string, bool) {
	switch p {
	case UserPort:
		return store.SessionUserPort, true
	case AdminPort:
		return store.SessionAdminPort, true
	}
	return "", false
}

// lifetimes returns the longest life and the idle timeout of a session of a user: the settings, and for the
// break-glass admin at most 1 hour and 15 minutes.
func (m *Manager) lifetimes(breakGlass bool) (time.Duration, time.Duration) {
	if breakGlass {
		return min(m.settings().MaxSessionAge, breakGlassMaxAge), min(m.settings().IdleTimeout, breakGlassIdle)
	}
	return m.settings().MaxSessionAge, m.settings().IdleTimeout
}

// CheckSession checks the session id that a browser sent on the port of from and returns its person. A port accepts
// only its own sessions: an id that is malformed, unknown, or of the other port gets ErrUnauthenticated. A session
// past its idle timeout or its lifetime ends here, with its audit log entry, and gets a *SessionEndedError. A user
// who is disabled or whose role does not fit the port gets ErrUnauthenticated, and a store that cannot be read gives
// ErrUnavailable. Every request with the session records its last use on this node.
func (m *Manager) CheckSession(ctx context.Context, from Origin, raw string) (Actor, error) {
	port, ok := sessionPort(from.Port)
	if !ok {
		return Actor{}, fmt.Errorf("%w: the %s port has no sessions", ErrUnauthenticated, from.Port)
	}
	sum, ok := parseSessionID(raw)
	if !ok {
		return Actor{}, ErrUnauthenticated
	}
	s, u, err := m.session(ctx, sum)
	if err != nil {
		return Actor{}, err
	}
	if s.Port != port {
		return Actor{}, ErrUnauthenticated
	}
	now := m.now()
	if reason := m.over(s, u, now); reason != "" {
		if err := m.endByTime(ctx, from, s, reason); err != nil {
			return Actor{}, err
		}
		return Actor{}, &SessionEndedError{Reason: reason}
	}
	p, err := sessionPerson(u, from.Port)
	if err != nil {
		return Actor{}, err
	}
	if now.Sub(lastUse(s)) >= seenEvery {
		if err := m.st.SessionSeen(ctx, sum, now); err != nil {
			return Actor{}, unavailable(err)
		}
	}
	return PersonActor(p).From(from), nil
}

// session reads the session with the id hash sum and its user.
func (m *Manager) session(ctx context.Context, sum [32]byte) (store.Session, store.User, error) {
	s, err := m.st.Session(ctx, sum)
	if errors.Is(err, store.ErrNotFound) {
		return store.Session{}, store.User{}, ErrUnauthenticated
	}
	if err != nil {
		return store.Session{}, store.User{}, unavailable(err)
	}
	u, err := m.st.User(ctx, s.UserID)
	if err != nil {
		// The schema keeps a user that has sessions, so a missing one is a damaged database.
		return store.Session{}, store.User{}, unavailable(err)
	}
	return s, u, nil
}

// over returns why session s of user u is over at now, or "" while it lasts. A setting lowered or turned off after
// the login counts as well as the end the session record holds.
func (m *Manager) over(s store.Session, u store.User, now time.Time) EndReason {
	age, idle := m.lifetimes(u.Kind == store.UserBreakGlass)
	switch {
	case u.Kind == store.UserLocal && !m.settings().LocalAccounts:
		return EndLocalAccountsOff
	case !now.Before(s.ExpiresAt) || !now.Before(s.CreatedAt.Add(age)):
		return EndMaxAge
	case now.Sub(lastUse(s)) >= idle:
		return EndIdle
	}
	return ""
}

// lastUse is the last request of session s that this node knows, or its login.
func lastUse(s store.Session) time.Time {
	if s.LastSeen.After(s.CreatedAt) {
		return s.LastSeen
	}
	return s.CreatedAt
}

// sessionPerson applies the rules of the port to the user of a session, as the user is now. Sessions end when the
// user is disabled or the role changes, so a refusal here means a change that raced with the request.
func sessionPerson(u store.User, port Port) (Person, error) {
	if u.Disabled {
		return Person{}, fmt.Errorf("%w: user %s is disabled", ErrUnauthenticated, u.Name)
	}
	p, err := loginPerson(u, port)
	if err != nil {
		return Person{}, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	return p, nil
}

// endByTime ends session s, which is over for reason, with a session.end entry by mirror itself. A session that
// another request ended first writes nothing. The sweep ends the sessions that no request finds over.
func (m *Manager) endByTime(ctx context.Context, from Origin, s store.Session, reason EndReason) error {
	err := m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		ended, err := a.EndSession(ctx, s.IDSHA256)
		if err != nil || !ended {
			return err
		}
		return m.record(ctx, a, SystemActor(from), KindSessionEnd, nil, append(sessionNotes(s),
			Note{Name: "reason", Value: string(reason)})...)
	})
	if err != nil {
		return unwritten(err)
	}
	return nil
}

// sessionNotes name session s in an audit log entry: its user, its reference, and its port.
func sessionNotes(s store.Session) []Note {
	return []Note{{Name: "user", Value: userRef(s.UserID)}, {Name: "session", Value: sessionRef(s.IDSHA256)},
		{Name: "session_port", Value: s.Port}}
}

// Logout ends the session whose id the browser sent on the port of from, with a logout entry by its user. An id that
// is malformed, unknown, or of the other port gets ErrUnauthenticated, and nothing is written.
func (m *Manager) Logout(ctx context.Context, from Origin, raw string) error {
	port, ok := sessionPort(from.Port)
	if !ok {
		return fmt.Errorf("%w: the %s port has no sessions", ErrUnauthenticated, from.Port)
	}
	sum, ok := parseSessionID(raw)
	if !ok {
		return ErrUnauthenticated
	}
	s, u, err := m.session(ctx, sum)
	if err != nil {
		return err
	}
	if s.Port != port {
		return ErrUnauthenticated
	}
	by := PersonActor(Person{ID: u.ID, Name: u.Name, Role: Role(u.Role)}).From(from)
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		ended, err := a.EndSession(ctx, sum)
		if err != nil {
			return err
		}
		if !ended {
			return ErrUnauthenticated
		}
		return m.record(ctx, a, by, KindLogout, nil, sessionNotes(s)...)
	})
}
