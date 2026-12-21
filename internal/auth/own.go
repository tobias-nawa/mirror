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
// token cannot change a password. A wrong current password is a failed login of the account: it counts toward the
// same streak, waits like one, writes login.fail, and the 100th disables the password, so a session left open cannot
// be used to guess the password.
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
	if err := checkPassword(next, u.Name, m.settings().PasswordMinLength); err != nil {
		return err
	}
	t := loginTry{from: by.origin, user: u, known: true, key: accountKey(u.ID), by: by,
		wrong: "wrong-current-password"}
	if err := m.checkCurrent(ctx, t, current); err != nil {
		return err
	}
	hash, err := hashPassword(m.random, next, m.params)
	if err != nil {
		return err
	}
	m.afterCheck()
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		now, err := a.User(ctx, u.ID)
		if err != nil {
			return err
		}
		if changed(u, now) {
			return errChanged
		}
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

// checkCurrent checks the current password of try t, a local user, under the waits of the account.
func (m *Manager) checkCurrent(ctx context.Context, t loginTry, current string) error {
	if err := m.beginTry(ctx, t); err != nil {
		return err
	}
	release, err := m.hashSlot(ctx)
	if err != nil {
		m.waits.abort(t.key)
		return err
	}
	ok, _, err := verifyPassword(string(t.user.PasswordHash), current, m.params, m.floor)
	release()
	switch {
	case err != nil:
		m.waits.abort(t.key)
		return fmt.Errorf("user %s: %w", t.user.Name, err)
	case !ok || t.user.PasswordDisabled || t.user.Disabled:
		return m.failed(ctx, t)
	}
	m.waits.succeed(t.key)
	return nil
}
