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
// TODO(#27): the setup wizard with the setup code.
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
	if _, err := ParseRole(string(u.Role)); err != nil {
		return 0, err
	}
	if err := checkPassword(u.Password, u.Name, m.set.PasswordMinLength); err != nil {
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
		id, err = a.CreateUser(ctx, store.User{Name: u.Name, Role: string(u.Role), Kind: store.UserLocal,
			PasswordHash: store.PasswordHash(hash), MustChangePassword: admins > 0, CreatedAt: m.now()})
		return err
	})
	return id, err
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
	if err := checkPassword(password, u.Name, m.set.PasswordMinLength); err != nil {
		return err
	}
	hash, err := hashPassword(m.random, password, m.params)
	if err != nil {
		return err
	}
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if err := a.SetPasswordHash(ctx, id, store.PasswordHash(hash), true); err != nil {
			return err
		}
		_, err := a.EndSessions(ctx, id)
		return err
	})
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
		_, err := a.CreateUser(ctx, store.User{Name: breakGlassName, Role: string(Admin), Kind: store.UserBreakGlass,
			PasswordHash: store.PasswordHash(hash), CreatedAt: m.now()})
		return err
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
		_, err := a.EndSessions(ctx, u.ID)
		return err
	})
	if err != nil {
		return Secret{}, err
	}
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
// admin stays enabled.
func (m *Manager) SetDisabled(ctx context.Context, by Actor, id int64, disabled bool) error {
	if err := Allow(by, UsersWrite, ""); err != nil {
		return err
	}
	if p, ok := by.Person(); ok && p.ID == id && !disabled {
		return fmt.Errorf("%w: no user enables their own account", ErrForbidden)
	}
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		u, err := a.User(ctx, id)
		if err != nil {
			return err
		}
		if disabled && u.Role == string(Admin) && !u.Disabled && u.Kind != store.UserBreakGlass {
			if err := lastAdminCheck(ctx, a, u.Name); err != nil {
				return err
			}
		}
		if err := a.SetUserDisabled(ctx, id, disabled); err != nil {
			return err
		}
		if !disabled {
			return nil
		}
		if err := a.RevokeTokensOf(ctx, id, m.now()); err != nil {
			return err
		}
		_, err = a.EndSessions(ctx, id)
		return err
	})
}

// SetRole gives user id a new role and ends the user's sessions. It needs users.write. No user changes their own
// role; the role of an OIDC user comes from the provider's groups, and the break-glass admin stays admin.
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
		if u.Role == string(Admin) && role != Admin && !u.Disabled {
			if err := lastAdminCheck(ctx, a, u.Name); err != nil {
				return err
			}
		}
		if err := a.SetUserRole(ctx, id, string(role)); err != nil {
			return err
		}
		_, err = a.EndSessions(ctx, id)
		return err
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
