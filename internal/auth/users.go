// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/tobias-nawa/mirror/internal/store"
)

// ErrLastAdmin means a change would leave no enabled admin, and the installation would lock itself out.
var ErrLastAdmin = errors.New("the last enabled admin cannot be removed, disabled, or given a lower role")

// breakGlassName is the user name of the break-glass admin. A local user cannot take it.
const breakGlassName = "break-glass"

// breakGlassBytes is the size of the break-glass secret: the concept asks for at least 128 random bits, and 256
// match a token.
const breakGlassBytes = 32

// NewUser is a local account to create.
type NewUser struct {
	Name     string
	Role     Role
	Password string
}

// CreateUser creates a local account and returns its id. It needs users.write: a logged-in admin or an operator on
// the host, who also creates the first admin. The user changes the password at the next login, because someone else
// picked it; only the first admin, made before any admin exists, keeps the password it was created with.
//
// TODO(#31): the setup wizard with the setup code.
func (m *Manager) CreateUser(ctx context.Context, by Actor, u NewUser) (int64, error) {
	if err := Allow(by, UsersWrite, ""); err != nil {
		return 0, err
	}
	if err := checkName("user", u.Name); err != nil {
		return 0, err
	}
	if strings.EqualFold(u.Name, breakGlassName) {
		return 0, fmt.Errorf("user name %q is kept for the break-glass admin; choose another", u.Name)
	}
	if hasOIDCPrefix(u.Name) {
		return 0, fmt.Errorf("%w: user names that start with %q are kept for OIDC users; choose another", ErrInvalid,
			oidcNamePrefix)
	}
	if _, err := ParseRole(string(u.Role)); err != nil {
		return 0, err
	}
	if err := checkPassword(u.Password, u.Name, m.settings().PasswordMinLength); err != nil {
		return 0, err
	}
	hash, err := hashPassword(m.random, u.Password, m.params)
	if err != nil {
		return 0, err
	}
	var id int64
	err = m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		admins, err := a.EnabledAdmins(ctx)
		if err != nil {
			return err
		}
		must := admins > 0
		id, err = a.CreateUser(ctx, store.User{Name: u.Name, Role: string(u.Role), Kind: store.UserLocal,
			PasswordHash: store.PasswordHash(hash), MustChangePassword: must, CreatedAt: m.now()})
		if err != nil {
			return err
		}
		return m.record(ctx, a, by, KindUserCreate, nil, append(userNotes(id, u.Name),
			Note{Name: "kind", Value: store.UserLocal}, Note{Name: "role", Value: string(u.Role)},
			Note{Name: "must_change_password", Value: boolText(must)})...)
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

// ResetPassword sets a password for local user id that the user has to change at the next login, and ends the
// user's sessions. It needs users.write. Mirror sends no reset mail; the admin hands the password over. A user
// changes their own password with ChangePassword.
func (m *Manager) ResetPassword(ctx context.Context, by Actor, id int64, password string) error {
	if err := Allow(by, UsersWrite, ""); err != nil {
		return err
	}
	if p, ok := by.Person(); ok && p.ID == id {
		return fmt.Errorf("%w: change your own password with the current one", ErrForbidden)
	}
	u, err := m.st.User(ctx, id)
	if err != nil {
		return err
	}
	if u.Kind != store.UserLocal {
		return fmt.Errorf("user %s is not a local account; only a local account has a password that a person picks",
			u.Name)
	}
	if err := checkPassword(password, u.Name, m.settings().PasswordMinLength); err != nil {
		return err
	}
	hash, err := hashPassword(m.random, password, m.params)
	if err != nil {
		return err
	}
	err = m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if err := a.SetPasswordHash(ctx, id, store.PasswordHash(hash), true); err != nil {
			return err
		}
		n, err := a.EndSessions(ctx, id)
		if err != nil {
			return err
		}
		return m.record(ctx, a, by, KindUserSignInChange, nil, append(userNotes(id, u.Name),
			Note{Name: "password", Value: "reset"}, Note{Name: "must_change_password", Value: "true"},
			sessionsNote(n))...)
	})
	if err != nil {
		return err
	}
	// The new password starts without the failures of the old one, also when they disabled it.
	m.waits.reset(accountKey(id))
	return nil
}

// CreateBreakGlass creates the break-glass admin and returns its secret, which is shown once. It needs auth.write.
func (m *Manager) CreateBreakGlass(ctx context.Context, by Actor) (Secret, error) {
	if err := Allow(by, AuthWrite, ""); err != nil {
		return Secret{}, err
	}
	secret, hash, err := m.newBreakGlassSecret()
	if err != nil {
		return Secret{}, err
	}
	err = m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		id, err := a.CreateUser(ctx, store.User{Name: breakGlassName, Role: string(Admin), Kind: store.UserBreakGlass,
			PasswordHash: store.PasswordHash(hash), CreatedAt: m.now()})
		if err != nil {
			return err
		}
		return m.record(ctx, a, by, KindUserCreate, nil, append(userNotes(id, breakGlassName),
			Note{Name: "kind", Value: store.UserBreakGlass}, Note{Name: "role", Value: string(Admin)})...)
	})
	if err != nil {
		return Secret{}, err
	}
	return secret, nil
}

// RotateBreakGlass gives the break-glass admin a new secret, shown once, and ends its sessions. It needs
// auth.write.
func (m *Manager) RotateBreakGlass(ctx context.Context, by Actor) (Secret, error) {
	if err := Allow(by, AuthWrite, ""); err != nil {
		return Secret{}, err
	}
	u, err := m.st.UserByName(ctx, breakGlassName)
	if err != nil {
		return Secret{}, err
	}
	if u.Kind != store.UserBreakGlass {
		return Secret{}, fmt.Errorf("user %s is not the break-glass admin", u.Name)
	}
	secret, hash, err := m.newBreakGlassSecret()
	if err != nil {
		return Secret{}, err
	}
	err = m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if err := a.SetPasswordHash(ctx, u.ID, store.PasswordHash(hash), false); err != nil {
			return err
		}
		n, err := a.EndSessions(ctx, u.ID)
		if err != nil {
			return err
		}
		return m.record(ctx, a, by, KindUserSignInChange, nil, append(userNotes(u.ID, u.Name),
			Note{Name: "secret", Value: "rotated"}, sessionsNote(n))...)
	})
	if err != nil {
		return Secret{}, err
	}
	m.waits.reset(accountKey(u.ID))
	return secret, nil
}

func (m *Manager) newBreakGlassSecret() (Secret, string, error) {
	buf := make([]byte, breakGlassBytes)
	defer clear(buf)
	if _, err := io.ReadFull(m.random, buf); err != nil {
		return Secret{}, "", fmt.Errorf("make the break-glass secret: %w", err)
	}
	s := tokenPrefix + "breakglass_" + hex.EncodeToString(buf)
	hash, err := hashPassword(m.random, s, m.params)
	if err != nil {
		return Secret{}, "", err
	}
	return Secret{v: s}, hash, nil
}

// SetDisabled disables or enables user id. Disabling revokes every token of the user and ends the user's sessions;
// enabling restores none of them. It needs users.write. No user enables their own account, and the last enabled
// admin stays enabled. A call that changes nothing writes nothing, also no audit log entry.
func (m *Manager) SetDisabled(ctx context.Context, by Actor, id int64, disabled bool) error {
	if err := Allow(by, UsersWrite, ""); err != nil {
		return err
	}
	if p, ok := by.Person(); ok && p.ID == id && !disabled {
		return fmt.Errorf("%w: no user enables their own account", ErrForbidden)
	}
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error { return m.setDisabled(ctx, a, by, id, disabled) })
}

// setDisabled is SetDisabled in the transaction of a. It writes user.disable or user.enable, and a token.revoke for
// each token that the disabling revoked.
func (m *Manager) setDisabled(ctx context.Context, a *store.Agreed, by Actor, id int64, disabled bool) error {
	u, err := a.User(ctx, id)
	if err != nil {
		return err
	}
	if u.Disabled == disabled {
		// Nothing changes: a disabled user holds no working token and no session, so there is nothing to write.
		return nil
	}
	if disabled && u.Role == string(Admin) && u.Kind != store.UserBreakGlass {
		if err := lastAdminCheck(ctx, a, u.Name); err != nil {
			return err
		}
	}
	if disabled {
		return m.disable(ctx, a, by, u)
	}
	if err := a.SetUserDisabled(ctx, id, false); err != nil {
		return err
	}
	return m.record(ctx, a, by, KindUserEnable, []Change{{Key: "disabled", Old: "true", New: "false"}},
		userNotes(id, u.Name)...)
}

// disable disables user u in the transaction of a, revokes its tokens, and ends its sessions. It writes
// user.disable, with the notes extra, and a token.revoke for each revoked token. The caller checks the rules.
func (m *Manager) disable(ctx context.Context, a *store.Agreed, by Actor, u store.User, extra ...Note) error {
	if err := a.SetUserDisabled(ctx, u.ID, true); err != nil {
		return err
	}
	revoked, err := a.RevokeTokensOf(ctx, u.ID, m.now())
	if err != nil {
		return err
	}
	n, err := a.EndSessions(ctx, u.ID)
	if err != nil {
		return err
	}
	notes := append(append(userNotes(u.ID, u.Name), extra...), sessionsNote(n))
	if err := m.record(ctx, a, by, KindUserDisable, []Change{{Key: "disabled", Old: "false", New: "true"}},
		notes...); err != nil {
		return err
	}
	for _, t := range revoked {
		if err := m.recordRevoke(ctx, a, by, t, Note{Name: "owner_disabled", Value: userRef(u.ID)}); err != nil {
			return err
		}
	}
	return nil
}

// SetRole gives user id a new role and ends the user's sessions. It needs users.write. No user changes their own
// role; the role of an OIDC user comes from the provider's groups, and the break-glass admin stays admin. The same
// role again changes nothing and writes nothing.
func (m *Manager) SetRole(ctx context.Context, by Actor, id int64, role Role) error {
	if err := Allow(by, UsersWrite, ""); err != nil {
		return err
	}
	if _, err := ParseRole(string(role)); err != nil {
		return err
	}
	if p, ok := by.Person(); ok && p.ID == id {
		return fmt.Errorf("%w: no user changes their own role", ErrForbidden)
	}
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		u, err := a.User(ctx, id)
		if err != nil {
			return err
		}
		switch u.Kind {
		case store.UserOIDC:
			return fmt.Errorf("user %s logs in with OIDC; the role comes from the groups at each login", u.Name)
		case store.UserBreakGlass:
			return fmt.Errorf("user %s is the break-glass admin and keeps the role admin", u.Name)
		}
		if u.Role == string(role) {
			return nil
		}
		if u.Role == string(Admin) && role != Admin && !u.Disabled {
			if err := lastAdminCheck(ctx, a, u.Name); err != nil {
				return err
			}
		}
		if err := a.SetUserRole(ctx, id, string(role)); err != nil {
			return err
		}
		n, err := a.EndSessions(ctx, id)
		if err != nil {
			return err
		}
		return m.record(ctx, a, by, KindUserChange, []Change{{Key: "role", Old: u.Role, New: string(role)}},
			append(userNotes(id, u.Name), sessionsNote(n))...)
	})
}

// lastAdminCheck refuses a change that leaves no enabled admin besides the break-glass admin: the break-glass
// account is for emergencies, and daily work needs an ordinary admin.
func lastAdminCheck(ctx context.Context, a *store.Agreed, name string) error {
	n, err := a.EnabledAdmins(ctx)
	if err != nil {
		return err
	}
	if n <= 1 {
		return fmt.Errorf("user %s: %w; make another user admin first", name, ErrLastAdmin)
	}
	return nil
}
