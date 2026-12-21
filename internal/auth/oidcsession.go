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
// changed, and never renames the user. A disabled user is refused with a login.fail entry. replaces is the session
// cookie that the browser sent, which the new session ends.
func (m *Manager) LoginOIDC(ctx context.Context, from Origin, id OIDCIdentity, replaces string) (Person, SessionID,
	error) {
	if from.Port != UserPort && from.Port != AdminPort {
		return Person{}, SessionID{}, fmt.Errorf("%w: no login on the %s port", ErrForbidden, from.Port)
	}
	if !from.Address.IsValid() {
		return Person{}, SessionID{}, errors.New("a login needs the client address")
	}
	if _, err := ParseRole(string(id.Role)); err != nil || id.Issuer == "" || id.Subject == "" {
		return Person{}, SessionID{}, errors.New("an OIDC login needs an issuer, a subject, and a known role")
	}
	u, err := m.oidcUser(ctx, from, id)
	if err != nil {
		return Person{}, SessionID{}, err
	}
	t := loginTry{from: from, name: u.Name, user: u, known: true, key: accountKey(u.ID), by: clientActor(from)}
	if u.Disabled {
		return Person{}, SessionID{}, errors.Join(ErrUnauthenticated, m.recordFail(ctx, t, "disabled"))
	}
	p, err := loginPerson(u, from.Port)
	if err != nil {
		return Person{}, SessionID{}, errors.Join(err, m.recordFail(ctx, t, "no-admin-role"))
	}
	sid, err := m.startSession(ctx, t, newSession{person: p, replaces: replaces})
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

// oidcUser returns the user of identity id, created or with the role of its groups set.
func (m *Manager) oidcUser(ctx context.Context, from Origin, id OIDCIdentity) (store.User, error) {
	u, err := m.st.UserByOIDC(ctx, id.Issuer, id.Subject)
	switch {
	case err == nil:
		if u.Role == string(id.Role) {
			return u, nil
		}
		return m.setOIDCRole(ctx, from, u, id.Role)
	case !errors.Is(err, store.ErrNotFound):
		return store.User{}, unavailable(err)
	}
	u, err = m.createOIDCUser(ctx, from, id)
	if err == nil {
		return u, nil
	}
	// Two first logins of one identity at once: the schema lets one create the user, and the other finds it.
	if found, ferr := m.st.UserByOIDC(ctx, id.Issuer, id.Subject); ferr == nil && found.Role == string(id.Role) {
		return found, nil
	}
	return store.User{}, err
}

// createOIDCUser creates the user of identity id, with a user.create entry by mirror itself.
func (m *Manager) createOIDCUser(ctx context.Context, from Origin, id OIDCIdentity) (store.User, error) {
	name, err := m.oidcName(ctx, id)
	if err != nil {
		return store.User{}, err
	}
	u := store.User{Name: name, Role: string(id.Role), Kind: store.UserOIDC, OIDCIssuer: id.Issuer,
		OIDCSubject: id.Subject, CreatedAt: m.now()}
	err = m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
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
		notes := append(userNotes(u.ID, u.Name), Note{Name: "source", Value: "oidc-login"})
		if u.Role == string(Admin) && role != Admin && !u.Disabled {
			admins, err := a.EnabledAdmins(ctx)
			if err != nil {
				return err
			}
			if admins <= 1 {
				notes = append(notes, NoteLastAdmin)
			}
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

// oidcName returns the user name for a new OIDC user: preferred_username when it passes the rules of a local user
// name and no user has it, else "oidc-" and the first 12 hex digits of the SHA-256 of issuer, a zero byte, and
// subject. The name is only for display; the identity stays the issuer and the subject.
func (m *Manager) oidcName(ctx context.Context, id OIDCIdentity) (string, error) {
	n := id.PreferredUsername
	if n != "" && checkName("user", n) == nil && !strings.EqualFold(n, breakGlassName) {
		_, err := m.st.UserByName(ctx, n)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return n, nil
		case err != nil:
			return "", unavailable(err)
		}
	}
	sum := sha256.Sum256([]byte(id.Issuer + "\x00" + id.Subject))
	return oidcNamePrefix + hex.EncodeToString(sum[:])[:oidcNameHex], nil
}
