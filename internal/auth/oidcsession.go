// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/tobias-nawa/mirror/internal/store"
)

// oidcNamePrefix starts the user name that mirror makes for an OIDC identity whose preferred_username cannot be
// used (docs/concepts/05-roles-and-auth.md, "The user of an OIDC login").
const oidcNamePrefix = "oidc-"

// oidcNameHex is the number of hex digits of the SHA-256 of the identity in such a name: 48 bits, so that two
// identities of one provider share a name only by a rare chance, and a person can still read the name.
const oidcNameHex = 12

// LoginOIDC starts a session on from.Port for the person of a finished OIDC login, as LoginWith does for a password.
// It finds the user by issuer and subject, never by a name or an email, and creates it at the first login with the
// role of its groups. A later login sets the role of the groups again, which ends the other sessions when it
// changed, and never renames the user. id.Role is empty when no group maps to a role: a known user is then
// disabled, which ends its sessions and tokens, and the login is refused with ErrNoRole. A role without the admin
// port is stored for a known user, then refused with ErrNoAdminRole there. An unknown user is not created for a
// refused login. A refused or disabled user gets a login.fail entry.
func (m *Manager) LoginOIDC(ctx context.Context, from Origin, id OIDCIdentity) (Person, SessionID, error) {
	if from.Port != UserPort && from.Port != AdminPort {
		return Person{}, SessionID{}, fmt.Errorf("%w: no login on the %s port", ErrForbidden, from.Port)
	}
	if !from.Address.IsValid() {
		return Person{}, SessionID{}, errors.New("a login needs the client address")
	}
	if _, err := ParseRole(string(id.Role)); (err != nil && id.Role != "") || id.Issuer == "" || id.Subject == "" {
		return Person{}, SessionID{}, errors.New("an OIDC login needs an issuer, a subject, and a known role")
	}
	u, err := m.oidcUser(ctx, from, id)
	if err != nil {
		return Person{}, SessionID{}, err
	}
	t := loginTry{from: from, name: u.Name, user: u, known: true, key: accountKey(u.ID), by: clientActor(from)}
	switch {
	case id.Role == "":
		return Person{}, SessionID{}, errors.Join(ErrNoRole, m.recordFail(ctx, t, "no-role"))
	case u.Disabled:
		return Person{}, SessionID{}, errors.Join(ErrUnauthenticated, m.recordFail(ctx, t, "disabled"))
	}
	p, err := loginPerson(u, from.Port)
	if err != nil {
		return Person{}, SessionID{}, errors.Join(err, m.recordFail(ctx, t, "no-admin-role"))
	}
	sid, err := m.startSession(ctx, t, newSession{person: p})
	if err != nil {
		return Person{}, SessionID{}, err
	}
	return p, sid, nil
}

// RecordOIDCFail writes the login.fail entry of an OIDC login from that ended before mirror knew the person, with
// a fixed result such as "oidc-expired". It never names what the provider or the browser sent.
func (m *Manager) RecordOIDCFail(ctx context.Context, from Origin, result string) error {
	err := m.recordAlone(context.WithoutCancel(ctx), clientActor(from), KindLoginFail,
		Note{Name: "account", Value: "unknown"}, Note{Name: "method", Value: store.UserOIDC},
		Note{Name: "result", Value: result})
	if err != nil {
		return unwritten(err)
	}
	return nil
}

// oidcUser returns the user of identity id: created, or with the role of its groups set, or disabled when no
// group maps to a role. An identity that the port refuses is not created; its error comes with a login.fail entry.
func (m *Manager) oidcUser(ctx context.Context, from Origin, id OIDCIdentity) (store.User, error) {
	u, err := m.st.UserByOIDC(ctx, id.Issuer, id.Subject)
	switch {
	case err == nil && id.Role == "":
		return m.disableOIDCUser(ctx, from, u)
	case err == nil && u.Role == string(id.Role):
		return u, nil
	case err == nil:
		return m.setOIDCRole(ctx, from, u, id.Role)
	case !errors.Is(err, store.ErrNotFound):
		return store.User{}, unavailable(err)
	}
	if refused, result := newOIDCRefused(id.Role, from.Port); refused != nil {
		return store.User{}, errors.Join(refused, m.RecordOIDCFail(ctx, from, result))
	}
	name, err := m.oidcName(ctx, id)
	if err != nil {
		return store.User{}, err
	}
	return m.firstOIDCLogin(ctx, from, id, name)
}

// firstOIDCLogin creates the user of identity id with name. Two first logins of one identity at once: the schema
// lets one create the user, and the other finds it. Another user took the name since oidcName looked: the user
// gets the name made from the identity, which no local user can have.
func (m *Manager) firstOIDCLogin(ctx context.Context, from Origin, id OIDCIdentity, name string) (store.User, error) {
	u, err := m.createOIDCUser(ctx, from, id, name)
	if err == nil {
		return u, nil
	}
	if found, ferr := m.st.UserByOIDC(ctx, id.Issuer, id.Subject); ferr == nil {
		if found.Role != string(id.Role) {
			return store.User{}, err
		}
		return found, nil
	}
	if hashed := oidcHashName(id); name != hashed {
		return m.createOIDCUser(ctx, from, id, hashed)
	}
	return store.User{}, err
}

// newOIDCRefused returns the refusal of the first login of an identity with role on port, and its result for
// login.fail, or nil when the user may be created.
func newOIDCRefused(role Role, port Port) (error, string) {
	switch {
	case role == "":
		return ErrNoRole, "no-role"
	case port == AdminPort && !role.Has(PackagesBlock):
		return ErrNoAdminRole, "no-admin-role"
	}
	return nil, ""
}

// createOIDCUser creates the user of identity id with name, with a user.create entry by mirror itself.
func (m *Manager) createOIDCUser(ctx context.Context, from Origin, id OIDCIdentity, name string) (store.User,
	error) {
	u := store.User{Name: name, Role: string(id.Role), Kind: store.UserOIDC, OIDCIssuer: id.Issuer,
		OIDCSubject: id.Subject, CreatedAt: m.now()}
	err := m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		var err error
		if u.ID, err = a.CreateUser(ctx, u); err != nil {
			return err
		}
		return m.record(ctx, a, SystemActor(from), KindUserCreate, nil, append(userNotes(u.ID, u.Name),
			Note{Name: "kind", Value: store.UserOIDC}, Note{Name: "role", Value: u.Role},
			Note{Name: "source", Value: "oidc-login"})...)
	})
	if err != nil {
		return store.User{}, err
	}
	return u, nil
}

// NoteLastAdmin marks the user.change entry of an OIDC login that took the admin role from the last enabled admin.
// The auditor raises an alert for it.
var NoteLastAdmin = Note{Name: "last-admin", Value: "removed"}

// setOIDCRole gives OIDC user u the role of its groups and ends its sessions, with a user.change entry by mirror
// itself: a removed right is gone at once (docs/concepts/05-roles-and-auth.md, "Forced end"). Unlike a change by a
// person, it may take the admin role from the last enabled admin: the provider is the authority on the groups, and
// the break-glass admin is the way back. The entry then carries NoteLastAdmin.
func (m *Manager) setOIDCRole(ctx context.Context, from Origin, u store.User, role Role) (store.User, error) {
	err := m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		notes, err := oidcChangeNotes(ctx, a, u, role != Admin)
		if err != nil {
			return err
		}
		if err := a.SetUserRole(ctx, u.ID, string(role)); err != nil {
			return err
		}
		n, err := a.EndSessions(ctx, u.ID)
		if err != nil {
			return err
		}
		return m.record(ctx, a, SystemActor(from), KindUserChange,
			[]Change{{Key: "role", Old: u.Role, New: string(role)}}, append(notes, sessionsNote(n))...)
	})
	if err != nil {
		return store.User{}, err
	}
	u.Role = string(role)
	return u, nil
}

// disableOIDCUser disables OIDC user u, whose groups no longer map to a role: its sessions end and its tokens are
// revoked at once, as for a user that an admin disables. Only an admin enables it again. It may disable the last
// enabled admin, as setOIDCRole may lower its role.
func (m *Manager) disableOIDCUser(ctx context.Context, from Origin, u store.User) (store.User, error) {
	if u.Disabled {
		return u, nil
	}
	err := m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		notes, err := oidcChangeNotes(ctx, a, u, true)
		if err != nil {
			return err
		}
		return m.disable(ctx, a, SystemActor(from), u, notes...)
	})
	if err != nil {
		return store.User{}, err
	}
	u.Disabled = true
	return u, nil
}

// oidcChangeNotes are the notes of a change of OIDC user u by a login, with NoteLastAdmin when the change takes the
// admin role from the last enabled admin.
func oidcChangeNotes(ctx context.Context, a *store.Agreed, u store.User, removesAdmin bool) ([]Note, error) {
	notes := []Note{{Name: "source", Value: "oidc-login"}}
	if !removesAdmin || u.Role != string(Admin) || u.Disabled {
		return notes, nil
	}
	admins, err := a.EnabledAdmins(ctx)
	if err != nil {
		return nil, err
	}
	if admins <= 1 {
		notes = append(notes, NoteLastAdmin)
	}
	return notes, nil
}

// oidcName returns the user name for a new OIDC user: preferred_username when it passes the rules of a local user
// name, is not reserved, and no user has it, else oidcHashName. The name is only for display; the identity stays
// the issuer and the subject.
func (m *Manager) oidcName(ctx context.Context, id OIDCIdentity) (string, error) {
	n := id.PreferredUsername
	if n != "" && checkName("user", n) == nil && !reservedOIDCName(n) {
		_, err := m.st.UserByName(ctx, n)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return n, nil
		case err != nil:
			return "", unavailable(err)
		}
	}
	return oidcHashName(id), nil
}

// oidcHashName is "oidc-" and the first 12 hex digits of the SHA-256 of the issuer, a zero byte, and the subject.
func oidcHashName(id OIDCIdentity) string {
	sum := sha256.Sum256([]byte(id.Issuer + "\x00" + id.Subject))
	return oidcNamePrefix + hex.EncodeToString(sum[:])[:oidcNameHex]
}

// reservedOIDCNames are names that a provider's preferred_username never becomes: the break-glass admin, and names
// that read as mirror itself or as a role in a list of users or in the audit log.
var reservedOIDCNames = []string{breakGlassName, "system", "mirror", "admin", "root"}

// reservedOIDCName reports whether n may not be the user name of an OIDC user. The prefix "oidc-" belongs to the
// names that mirror makes, so that one never collides with a name that a person picked.
func reservedOIDCName(n string) bool {
	if hasOIDCPrefix(n) {
		return true
	}
	for _, r := range reservedOIDCNames {
		if strings.EqualFold(n, r) {
			return true
		}
	}
	return false
}

// hasOIDCPrefix reports whether n starts with the prefix of the names that mirror makes, in any case.
func hasOIDCPrefix(n string) bool {
	return len(n) >= len(oidcNamePrefix) && strings.EqualFold(n[:len(oidcNamePrefix)], oidcNamePrefix)
}
