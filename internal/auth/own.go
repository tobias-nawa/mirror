// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"fmt"

	"github.com/tobias-nawa/mirror/internal/store"
)

// ChangePassword sets a new password for the person of a session, after the current password was checked, clears
// the mark of a password that an admin set, and ends every session of the user, the one of the call included. A
// token cannot change a password. A wrong current password counts as a failed login of the account and waits like
// one, so a session left open cannot be used to guess the password.
func (m *Manager) ChangePassword(ctx context.Context, by Actor, current, next string) error {
	p, err := SessionPerson(by)
	if err != nil {
		return err
	}
	u, err := m.st.User(ctx, p.ID)
	if err != nil {
		return err
	}
	if u.Kind != store.UserLocal {
		return fmt.Errorf("user %s has no password that a person picks", u.Name)
	}
	if err := checkPassword(next, u.Name, m.set.PasswordMinLength); err != nil {
		return err
	}
	if err := m.checkCurrent(ctx, u, current); err != nil {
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

// checkCurrent checks the current password of local user u under the waits of the account.
func (m *Manager) checkCurrent(ctx context.Context, u store.User, current string) error {
	key := accountKey(u.ID)
	if err := m.waits.begin(key, m.now()); err != nil {
		return err
	}
	release, err := m.hashSlot(ctx)
	if err != nil {
		m.waits.abort(key)
		return err
	}
	ok, _, err := verifyPassword(string(u.PasswordHash), current, m.params, m.floor)
	release()
	switch {
	case err != nil:
		m.waits.abort(key)
		return fmt.Errorf("user %s: %w", u.Name, err)
	case !ok || u.PasswordDisabled:
		if fails, wait := m.waits.fail(key, m.now()); wait > 0 {
			return &WaitError{Failures: fails, Wait: wait}
		}
		return ErrUnauthenticated
	}
	m.waits.succeed(key)
	return nil
}
