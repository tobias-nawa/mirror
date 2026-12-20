// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/tobias-nawa/mirror/internal/store"
)

// Login checks the name and password of a local account or the break-glass admin for a login from, on the user
// port or the admin port, and returns the person. from also goes on the audit log entry of a new hash. A wrong name, a wrong password, an OIDC account, a disabled
// account, and a local account while auth.local_accounts is off all get ErrUnauthenticated after the same work. A
// hash made with other values than the current ones is made again.
//
// TODO(#27): the wait after failed logins and the limit of 100, and the session that the login page starts.
// TODO(#96): the OIDC login finds or creates its user by issuer and subject and sets the role from the groups.
func (m *Manager) Login(ctx context.Context, from Origin, name, password string) (Person, error) {
	port := from.Port
	if port != UserPort && port != AdminPort {
		return Person{}, fmt.Errorf("%w: no login on the %s port", ErrForbidden, port)
	}
	u, err := m.st.UserByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		m.burn(password)
		return Person{}, ErrUnauthenticated
	}
	if err != nil {
		return Person{}, unavailable(err)
	}
	if u.Kind == store.UserOIDC || (u.Kind == store.UserLocal && !m.set.LocalAccounts) {
		m.burn(password)
		return Person{}, ErrUnauthenticated
	}
	ok, rehash, err := verifyPassword(string(u.PasswordHash), password, m.params, m.floor)
	if err != nil {
		return Person{}, fmt.Errorf("user %s: %w", u.Name, err)
	}
	if !ok || u.Disabled {
		return Person{}, ErrUnauthenticated
	}
	p, err := loginPerson(u, port)
	if err != nil {
		return Person{}, err
	}
	// A new hash that cannot be stored with its audit log entry fails the login, as every write without its entry
	// fails (decision 0027): the login is refused rather than let a password hash change without a record.
	if rehash {
		if err := m.rehash(ctx, PersonActor(p).From(from), u, password); err != nil {
			return Person{}, err
		}
	}
	return p, nil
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
		return Person{}, fmt.Errorf("%w: this account has no admin role; use the user web UI", ErrForbidden)
	}
	return p, nil
}

// rehash stores a hash of password with the current values, for by, the user who logs in. It writes only when the
// stored hash is still the one that was checked, so a password change at the same time is not undone.
func (m *Manager) rehash(ctx context.Context, by Actor, u store.User, password string) error {
	hash, err := hashPassword(m.random, password, m.params)
	if err != nil {
		return err
	}
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		now, err := a.User(ctx, u.ID)
		if err != nil {
			return err
		}
		if now.PasswordHash != u.PasswordHash {
			return nil
		}
		if err := a.SetPasswordHash(ctx, u.ID, store.PasswordHash(hash), now.MustChangePassword); err != nil {
			return err
		}
		return m.record(ctx, a, by, KindUserSignInChange, nil, append(userNotes(u.ID, u.Name),
			Note{Name: "password", Value: "rehashed"})...)
	})
}

// ChangePassword sets a new password for the person of a session, after the current password was checked, clears
// the mark of a password that an admin set, and ends every session of the user. A token cannot change a password.
func (m *Manager) ChangePassword(ctx context.Context, by Actor, current, next string) error {
	if by.person == nil {
		return fmt.Errorf("%w: only a logged-in person changes their own password", ErrForbidden)
	}
	u, err := m.st.User(ctx, by.person.ID)
	if err != nil {
		return err
	}
	if u.Kind != store.UserLocal {
		return fmt.Errorf("user %s has no password that a person picks", u.Name)
	}
	ok, _, err := verifyPassword(string(u.PasswordHash), current, m.params, m.floor)
	if err != nil {
		return fmt.Errorf("user %s: %w", u.Name, err)
	}
	if !ok {
		return ErrUnauthenticated
	}
	if err := checkPassword(next, u.Name, m.set.PasswordMinLength); err != nil {
		return err
	}
	hash, err := hashPassword(m.random, next, m.params)
	if err != nil {
		return err
	}
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if err := a.SetPasswordHash(ctx, u.ID, store.PasswordHash(hash), false); err != nil {
			return err
		}
		n, err := a.EndSessions(ctx, u.ID)
		if err != nil {
			return err
		}
		return m.record(ctx, a, by, KindUserSignInChange, nil, append(userNotes(u.ID, u.Name),
			Note{Name: "password", Value: "changed"}, Note{Name: "must_change_password", Value: "false"},
			sessionsNote(n))...)
	})
}
