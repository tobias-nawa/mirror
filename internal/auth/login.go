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

// loginTry is one login while it runs.
type loginTry struct {
	from  Origin
	name  string
	user  store.User
	known bool
	key   waitKey
}

// method names how a try logs in, for the audit log: the break-glass admin or a local account.
func (t loginTry) method() string {
	if t.known && t.user.Kind == store.UserBreakGlass {
		return "break-glass"
	}
	return store.UserLocal
}

// notes name the account of a try in an audit log entry. A name that is no account is not recorded: a person may
// have typed the password into the name field.
func (t loginTry) notes(result string) []Note {
	account := Note{Name: "account", Value: "unknown"}
	if t.known {
		account = Note{Name: "user", Value: userRef(t.user.ID)}
	}
	return []Note{account, {Name: "method", Value: t.method()}, {Name: "result", Value: result}}
}

// Login checks the name and password of a local account or the break-glass admin for a login from, on the user
// port or the admin port, and starts a session of that port with a new id. It returns the person and the session
// id, which the caller sets as the cookie of the port.
//
// A wrong name, a wrong password, an OIDC account, a disabled account or password, a local account while
// auth.local_accounts is off, and the break-glass admin on the user port all get ErrUnauthenticated after the same
// work, and count as a failure in a row of that name. From the 5th failure the answer is a *WaitError, and a try
// during the wait is refused without a check; the 100th failure disables the password of an account. Every try
// writes the audit log: login with the session, or login.fail with the client address as the actor. A hash made with
// other values than the current ones is made again.
//
// TODO(#96): the OIDC login finds or creates its user by issuer and subject and sets the role from the groups.
// TODO(#109): every try of the break-glass admin raises the alert break-glass-login.
func (m *Manager) Login(ctx context.Context, from Origin, name, password string) (Person, SessionID, error) {
	t, err := m.beginLogin(ctx, from, name)
	if err != nil {
		return Person{}, SessionID{}, err
	}
	if err := m.waits.begin(t.key, m.now()); err != nil {
		return Person{}, SessionID{}, errors.Join(err, m.recordFail(ctx, t, "wait"))
	}
	ok, rehash, err := m.checkTry(ctx, t, password)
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
		if hash, err = hashPassword(m.random, password, m.params); err != nil {
			return Person{}, SessionID{}, err
		}
	}
	id, err := m.startSession(ctx, t, p, hash)
	if err != nil {
		return Person{}, SessionID{}, err
	}
	return p, id, nil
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
	t := loginTry{from: from, name: name, key: nameKey(name)}
	u, err := m.st.UserByName(ctx, name)
	switch {
	case err == nil:
		t.user, t.known, t.key = u, true, accountKey(u.ID)
	case !errors.Is(err, store.ErrNotFound):
		return loginTry{}, unavailable(err)
	}
	return t, nil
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
		(u.Kind == store.UserLocal && m.set.LocalAccounts))
	if usable && u.Kind == store.UserBreakGlass && t.from.Port != AdminPort {
		usable = false
	}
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
func (m *Manager) failed(ctx context.Context, t loginTry) error {
	fails, wait := m.waits.fail(t.key, m.now())
	var answer error = ErrUnauthenticated
	if wait > 0 {
		answer = &WaitError{Failures: fails, Wait: wait}
	}
	notes := append(t.notes("wrong"), Note{Name: "failures", Value: strconv.Itoa(fails)})
	// At or past the 100th failure: a count that moved on while the write of the disable failed still disables.
	if !t.known || fails < disableAtFails || t.user.Kind == store.UserOIDC || t.user.PasswordDisabled {
		if err := m.recordAlone(ctx, clientActor(t.from), KindLoginFail, notes...); err != nil {
			return errors.Join(answer, unwritten(err))
		}
		return answer
	}
	err := m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if err := m.record(ctx, a, clientActor(t.from), KindLoginFail, nil, notes...); err != nil {
			return err
		}
		if err := a.DisablePassword(ctx, t.user.ID); err != nil {
			return err
		}
		// The client whose try was the 100th is the actor: its address is what an investigation follows.
		return m.record(ctx, a, clientActor(t.from), KindUserSignInChange, nil, append(userNotes(t.user.ID,
			t.user.Name), Note{Name: "password", Value: "disabled"}, Note{Name: "failures", Value: strconv.Itoa(fails)})...)
	})
	if err != nil {
		return errors.Join(answer, unwritten(err))
	}
	return answer
}

// recordFail writes the login.fail entry of try t, which was refused with result.
func (m *Manager) recordFail(ctx context.Context, t loginTry, result string) error {
	if err := m.recordAlone(ctx, clientActor(t.from), KindLoginFail, t.notes(result)...); err != nil {
		return unwritten(err)
	}
	return nil
}

// startSession stores a new session of person p on the port of try t, with its login entry, and returns its id.
// With a hash, the new hash of the password goes in the same transaction: a new hash that cannot be stored with its
// audit log entry fails the login, as every write without its entry fails (decision 0027).
func (m *Manager) startSession(ctx context.Context, t loginTry, p Person, hash string) (SessionID, error) {
	port, _ := sessionPort(t.from.Port)
	id, sum, err := newSessionID(m.random)
	if err != nil {
		return SessionID{}, err
	}
	now := m.now()
	age, _ := m.lifetimes(p.BreakGlass)
	s := store.Session{IDSHA256: sum, UserID: p.ID, Port: port, CreatedAt: now, ExpiresAt: now.Add(age)}
	by := PersonActor(p).From(t.from)
	err = m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if hash != "" {
			if err := m.rehash(ctx, a, by, t.user, hash); err != nil {
				return err
			}
		}
		if err := a.CreateSession(ctx, s); err != nil {
			return err
		}
		return m.record(ctx, a, by, KindLogin, nil, append(sessionNotes(s),
			Note{Name: "method", Value: t.method()},
			Note{Name: "expires", Value: s.ExpiresAt.UTC().Format(time.RFC3339)})...)
	})
	if err != nil {
		return SessionID{}, err
	}
	return id, nil
}

// loginPerson applies the rules of the port after the password was checked.
func loginPerson(u store.User, port Port) (Person, error) {
	role, err := ParseRole(u.Role)
	if err != nil {
		return Person{}, fmt.Errorf("%w: user %s has the role %q, which this version does not know", ErrForbidden,
			u.Name, u.Role)
	}
	p := Person{ID: u.ID, Name: u.Name, Role: role, BreakGlass: u.Kind == store.UserBreakGlass,
		MustChangePassword: u.MustChangePassword}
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
