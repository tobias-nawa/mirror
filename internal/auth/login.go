// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// ErrNoAdminRole is the refusal of a reader or a developer on the admin port, after the password was checked. It
// wraps ErrForbidden.
var ErrNoAdminRole = fmt.Errorf("%w: this account has no admin role; use the user web UI", ErrForbidden)

// BreakGlassName is the user name of the break-glass admin. Its login form has only the secret, so the login page
// sends this name with it.
const BreakGlassName = breakGlassName

// LoginRequest is one login: the name and the password typed, and the session id of the cookie the browser sent on
// the port, if any, which the new session replaces.
type LoginRequest struct {
	Name     string
	Password string
	Replaces string
}

// loginTry is one check of a password while it runs: a login, or the current password of a change.
type loginTry struct {
	from  Origin
	name  string
	user  store.User
	known bool
	key   waitKey
	// by writes the entries of a failure: the client address of a login, or the person who changes a password.
	by Actor
	// wrong is the result of a wrong password in the entry.
	wrong string
}

// method names how a try logs in, for the audit log: the break-glass admin or a local account.
func (t loginTry) method() string {
	if t.known && t.user.Kind == store.UserBreakGlass {
		return "break-glass"
	}
	if t.known && t.user.Kind == store.UserOIDC {
		return store.UserOIDC
	}
	return store.UserLocal
}

// notes name the account of a try in an audit log entry. A name that is no account is not recorded: a person may
// have typed the password into the name field.
func (t loginTry) notes(result string) []Note {
	return append(keyNotes(t.key), Note{Name: "method", Value: t.method()}, Note{Name: "result", Value: result})
}

// keyNotes name the account of a streak in an audit log entry, or say that the name is no account.
func keyNotes(k waitKey) []Note {
	if k.user != 0 {
		return []Note{{Name: "user", Value: userRef(k.user)}}
	}
	return []Note{{Name: "account", Value: "unknown"}}
}

// errChanged is the answer to a login or a change of a password whose account changed between the check of the
// password and the write: a new password, a disabled account or password, or another role or kind.
var errChanged = fmt.Errorf("%w: the account changed during the check; try again", ErrUnauthenticated)

// Login checks the name and password of a local account or the break-glass admin for a login from, on the user
// port or the admin port, and starts a session of that port with a new id; see LoginWith.
func (m *Manager) Login(ctx context.Context, from Origin, name, password string) (Person, SessionID, error) {
	return m.LoginWith(ctx, from, LoginRequest{Name: name, Password: password})
}

// LoginWith checks the name and password of r for a login from, on the user port or the admin port, and starts a
// session of that port with a new id. It ends the session that r replaces, and the oldest sessions of the user
// beyond maxUserSessions. It returns the person and the session id, which the caller sets as the cookie of the port.
//
// A wrong name, a wrong password, an OIDC account, a disabled account or password, a local account while
// auth.local_accounts is off, and the break-glass name on any port but the admin port all get ErrUnauthenticated
// after the same work, and count as a failure in a row of that name; the break-glass name off the admin port counts
// as a name that is no account. From the 5th failure the answer is a *WaitError, and a try during the wait is refused
// without a check; the 100th failure disables the password of an account. Every check writes the audit log: login
// with the session, or login.fail with the client address as the actor; of the tries refused during one wait only
// the first, and one entry with their count when the wait is over. A hash made with other values than the current
// ones is made again.
//
// TODO(#96): the OIDC login finds or creates its user by issuer and subject and sets the role from the groups.
func (m *Manager) LoginWith(ctx context.Context, from Origin, r LoginRequest) (Person, SessionID, error) {
	t, err := m.beginLogin(ctx, from, r.Name)
	if err != nil {
		return Person{}, SessionID{}, err
	}
	if err := m.beginTry(ctx, t); err != nil {
		return Person{}, SessionID{}, err
	}
	ok, rehash, err := m.checkTry(ctx, t, r.Password)
	if err != nil {
		m.waits.abort(t.key)
		return Person{}, SessionID{}, err
	}
	if !ok {
		return Person{}, SessionID{}, m.failed(ctx, t)
	}
	m.waits.succeed(t.key)
	p, err := loginPerson(t.user, from.Port)
	if err != nil {
		result := "unknown-role"
		if errors.Is(err, ErrNoAdminRole) {
			result = "no-admin-role"
		}
		return Person{}, SessionID{}, errors.Join(err, m.recordFail(ctx, t, result))
	}
	var hash string
	if rehash {
		if hash, err = hashPassword(m.random, r.Password, m.params); err != nil {
			return Person{}, SessionID{}, err
		}
	}
	m.afterCheck()
	id, err := m.startSession(ctx, t, newSession{person: p, hash: hash, replaces: r.Replaces})
	if errors.Is(err, errChanged) {
		return Person{}, SessionID{}, errors.Join(err, m.recordFail(ctx, t, "changed"))
	}
	if err != nil {
		return Person{}, SessionID{}, err
	}
	return p, id, nil
}

// afterCheck runs the seam of tests between the check of a password and its write.
func (m *Manager) afterCheck() {
	if m.checked != nil {
		m.checked()
	}
}

// beginLogin checks the origin and reads the account of name.
func (m *Manager) beginLogin(ctx context.Context, from Origin, name string) (loginTry, error) {
	if from.Port != UserPort && from.Port != AdminPort {
		return loginTry{}, fmt.Errorf("%w: no login on the %s port", ErrForbidden, from.Port)
	}
	if !from.Address.IsValid() {
		// The audit log names a failed login by the address, so a login without one cannot be recorded.
		return loginTry{}, errors.New("a login needs the client address")
	}
	t := loginTry{from: from, name: name, by: clientActor(from), wrong: "wrong"}
	u, err := m.st.UserByName(ctx, name)
	switch {
	// The break-glass admin exists only on the admin port. Elsewhere its name is a name that is no account, so a
	// flood of tries on the user port neither waits nor disables the secret.
	case err == nil && (u.Kind != store.UserBreakGlass || from.Port == AdminPort):
		t.user, t.known, t.key = u, true, accountKey(u.ID)
	case err == nil || errors.Is(err, store.ErrNotFound):
		t.key = m.waits.nameKey(name)
	default:
		return loginTry{}, unavailable(err)
	}
	return t, nil
}

// beginTry starts the check of try t under the waits of its key. A try during the wait gets the *WaitError, and the
// first one of the wait writes login.fail. A wait that ended with tries refused during it gets its entry first.
func (m *Manager) beginTry(ctx context.Context, t loginTry) error {
	refused, ended := m.waits.begin(t.key, m.now())
	if refused != nil {
		if !refused.first {
			return refused.answer
		}
		return errors.Join(refused.answer, m.recordFail(ctx, t, "wait"))
	}
	if ended != nil {
		if err := m.recordWaitEnded(ctx, *ended); err != nil {
			m.waits.abort(t.key)
			m.waits.putBack([]waitsEnded{*ended})
			return err
		}
	}
	return nil
}

// recordWaitEnded writes the entry of a wait that ended with tries refused during it: one entry by mirror itself
// with their count, in place of one entry for each. Like every entry of a failure, it is written also when the
// client hangs up.
func (m *Manager) recordWaitEnded(ctx context.Context, e waitsEnded) error {
	ctx = context.WithoutCancel(ctx)
	notes := append(keyNotes(e.key), Note{Name: "result", Value: "refused-during-wait"},
		Note{Name: "refused", Value: strconv.Itoa(e.refused)})
	if err := m.recordAlone(ctx, SystemActor(Origin{}), KindLoginFail, notes...); err != nil {
		return unwritten(err)
	}
	return nil
}

// checkTry checks the password of try t. It returns whether the account may log in with it, and whether its hash
// should be made again with the current values. An account that cannot log in with a password here costs the
// same work as a wrong password.
func (m *Manager) checkTry(ctx context.Context, t loginTry, password string) (bool, bool, error) {
	release, err := m.hashSlot(ctx)
	if err != nil {
		return false, false, err
	}
	defer release()
	u := t.user
	usable := t.known && !u.PasswordDisabled && !u.Disabled && (u.Kind == store.UserBreakGlass ||
		(u.Kind == store.UserLocal && m.settings().LocalAccounts))
	if !usable {
		m.burn(password)
		return false, false, nil
	}
	ok, rehash, err := verifyPassword(string(u.PasswordHash), password, m.params, m.floor)
	if err != nil {
		return false, false, fmt.Errorf("user %s: %w", u.Name, err)
	}
	return ok, rehash, nil
}

// failed counts the failure of try t, writes its entry, and disables the password of the account at the 100th
// failure in a row. It returns the answer for the client.
//
// The entry and the disable are written also when the client hangs up: a client that drops the connection after
// each guess must not get guesses without an entry or past the 100th.
func (m *Manager) failed(ctx context.Context, t loginTry) error {
	ctx = context.WithoutCancel(ctx)
	fails, wait := m.waits.fail(t.key, m.now())
	var answer error = ErrUnauthenticated
	if wait > 0 {
		answer = &WaitError{Failures: fails, Wait: wait}
	}
	notes := append(t.notes(t.wrong), Note{Name: "failures", Value: strconv.Itoa(fails)})
	// At or past the 100th failure: a count that moved on while the write of the disable failed still disables.
	if !t.known || fails < disableAtFails || t.user.Kind == store.UserOIDC || t.user.PasswordDisabled {
		if err := m.recordAlone(ctx, t.by, KindLoginFail, notes...); err != nil {
			return errors.Join(answer, unwritten(err))
		}
		return answer
	}
	err := m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if err := m.record(ctx, a, t.by, KindLoginFail, nil, notes...); err != nil {
			return err
		}
		if err := a.DisablePassword(ctx, t.user.ID); err != nil {
			return err
		}
		// The author of the 100th try is the actor: its address is what an investigation follows.
		return m.record(ctx, a, t.by, KindUserSignInChange, nil, append(userNotes(t.user.ID,
			t.user.Name), Note{Name: "password", Value: "disabled"}, Note{Name: "failures", Value: strconv.Itoa(fails)})...)
	})
	if err != nil {
		return errors.Join(answer, unwritten(err))
	}
	return answer
}

// recordFail writes the login.fail entry of try t, which was refused with result, also when the client hangs up.
func (m *Manager) recordFail(ctx context.Context, t loginTry, result string) error {
	if err := m.recordAlone(context.WithoutCancel(ctx), t.by, KindLoginFail, t.notes(result)...); err != nil {
		return unwritten(err)
	}
	return nil
}

// changed reports whether user u, as checked, differs now in what a login or a change of a password relies on.
func changed(u, now store.User) bool {
	return now.PasswordHash != u.PasswordHash || now.PasswordDisabled || now.Disabled || now.Role != u.Role ||
		now.Kind != u.Kind
}

// newSession is what startSession stores: the person, a new hash of the password or "", and the session id of the
// cookie that the new session replaces, or "".
type newSession struct {
	person   Person
	hash     string
	replaces string
}

// startSession stores a new session of n.person on the port of try t, with its login entry, and returns its id. In
// the same transaction it checks that the account is still the one that was checked, stores the new hash, ends the
// session that n replaces, and ends the oldest sessions of the user beyond maxUserSessions: a new hash that cannot be
// stored with its audit log entry fails the login, as every write without its entry fails (decision 0027).
func (m *Manager) startSession(ctx context.Context, t loginTry, n newSession) (SessionID, error) {
	port, _ := sessionPort(t.from.Port)
	id, sum, err := newSessionID(m.random)
	if err != nil {
		return SessionID{}, err
	}
	old, err := m.replaced(ctx, n.replaces, port)
	if err != nil {
		return SessionID{}, err
	}
	now := m.now()
	age, _ := m.lifetimes(n.person.BreakGlass)
	s := store.Session{IDSHA256: sum, UserID: n.person.ID, Port: port, CreatedAt: now, ExpiresAt: now.Add(age)}
	by := PersonActor(n.person).From(t.from)
	err = m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		current, err := a.User(ctx, t.user.ID)
		if err != nil {
			return err
		}
		if changed(t.user, current) {
			return errChanged
		}
		if n.hash != "" {
			if err := m.rehash(ctx, a, by, t.user, n.hash); err != nil {
				return err
			}
		}
		if err := a.CreateSession(ctx, s); err != nil {
			return err
		}
		if err := m.record(ctx, a, by, KindLogin, nil, append(sessionNotes(s),
			Note{Name: "method", Value: t.method()},
			Note{Name: "expires", Value: s.ExpiresAt.UTC().Format(time.RFC3339)})...); err != nil {
			return err
		}
		if err := m.endSessionIn(ctx, a, by, old, "replaced"); err != nil {
			return err
		}
		return m.endOverLimit(ctx, a, by, s)
	})
	if err != nil {
		return SessionID{}, err
	}
	return id, nil
}

// replaced returns the session of port whose id raw a login replaces, or nil when raw names none: a cookie without
// a session, or with a session of the other port, which a login on this port never ends.
func (m *Manager) replaced(ctx context.Context, raw, port string) (*store.Session, error) {
	sum, ok := parseSessionID(raw)
	if !ok {
		return nil, nil
	}
	s, err := m.st.Session(ctx, sum)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, unavailable(err)
	case s.Port != port:
		return nil, nil
	}
	return &s, nil
}

// endSessionIn ends session s, if not nil and still open, in the transaction of a, with a session.end entry by by
// for reason.
func (m *Manager) endSessionIn(ctx context.Context, a *store.Agreed, by Actor, s *store.Session, reason string) error {
	if s == nil {
		return nil
	}
	ended, err := a.EndSession(ctx, s.IDSHA256)
	if err != nil || !ended {
		return err
	}
	return m.record(ctx, a, by, KindSessionEnd, nil, append(sessionNotes(*s), Note{Name: "reason", Value: reason})...)
}

// endOverLimit ends the oldest sessions of the user of the new session beyond maxUserSessions, each with a
// session.end entry by by. The new session always stays, also when a clock that stepped back makes it look older.
func (m *Manager) endOverLimit(ctx context.Context, a *store.Agreed, by Actor, fresh store.Session) error {
	all, err := a.SessionsOf(ctx, fresh.UserID)
	if err != nil {
		return err
	}
	kept := 1
	for _, s := range all {
		if s.IDSHA256 == fresh.IDSHA256 {
			continue
		}
		if kept < maxUserSessions {
			kept++
			continue
		}
		if err := m.endSessionIn(ctx, a, by, &s, "limit"); err != nil {
			return err
		}
	}
	return nil
}

// loginPerson applies the rules of the port after the password was checked.
func loginPerson(u store.User, port Port) (Person, error) {
	role, err := ParseRole(u.Role)
	if err != nil {
		return Person{}, fmt.Errorf("%w: user %s has the role %q, which this version does not know", ErrForbidden,
			u.Name, u.Role)
	}
	p := Person{ID: u.ID, Name: u.Name, Role: role, BreakGlass: u.Kind == store.UserBreakGlass,
		MustChangePassword: u.MustChangePassword, Language: u.Language}
	switch {
	case p.BreakGlass && port != AdminPort:
		return Person{}, fmt.Errorf("%w: the break-glass admin logs in on the admin port only", ErrForbidden)
	case port == AdminPort && !role.Has(PackagesBlock):
		return Person{}, ErrNoAdminRole
	}
	return p, nil
}

// rehash stores hash, made with the current values, for by, the user who logs in, in the transaction of a. It writes
// only when the stored hash is still the one that was checked and not disabled, so a change at the same time is not
// undone.
func (m *Manager) rehash(ctx context.Context, a *store.Agreed, by Actor, u store.User, hash string) error {
	now, err := a.User(ctx, u.ID)
	if err != nil {
		return err
	}
	if now.PasswordHash != u.PasswordHash || now.PasswordDisabled {
		return nil
	}
	if err := a.SetPasswordHash(ctx, u.ID, store.PasswordHash(hash), now.MustChangePassword); err != nil {
		return err
	}
	return m.record(ctx, a, by, KindUserSignInChange, nil, append(userNotes(u.ID, u.Name),
		Note{Name: "password", Value: "rehashed"})...)
}
