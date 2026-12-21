// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"
)

// The kinds of user (docs/concepts/05-roles-and-auth.md).
const (
	UserLocal      = "local"
	UserOIDC       = "oidc"
	UserBreakGlass = "break-glass"
)

const redacted = "[redacted]"

// PasswordHash is the encoded hash of a password or of the break-glass secret. The store seals it per field and
// prints it only as "[redacted]".
type PasswordHash string

// String returns "[redacted]".
func (PasswordHash) String() string { return redacted }

// GoString returns "[redacted]".
func (PasswordHash) GoString() string { return redacted }

// Format writes "[redacted]" for every verb.
func (PasswordHash) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalJSON writes "[redacted]" as a JSON string.
func (PasswordHash) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText writes "[redacted]".
func (PasswordHash) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// LogValue writes "[redacted]" to a log/slog record.
func (PasswordHash) LogValue() slog.Value { return slog.StringValue(redacted) }

// User is a row of the users table.
type User struct {
	ID   int64
	Name string
	// Role is reader, developer, security-admin, or admin. The store reads it as it is; the auth package refuses a
	// role it does not know.
	Role string
	Kind string
	// PasswordHash is empty for an OIDC user.
	PasswordHash PasswordHash
	OIDCIssuer   string
	OIDCSubject  string
	Disabled     bool
	// MustChangePassword is set when an admin set the password; the user changes it at the next login.
	MustChangePassword bool
	// PasswordDisabled is set after 100 failed logins in a row; a new password hash clears it.
	PasswordDisabled bool
	// Language is the user's choice of language for the web UIs, a row of user_languages; empty means "browser":
	// the header Accept-Language decides (decision 0067).
	Language  string
	CreatedAt time.Time
}

func (u User) check() error {
	switch {
	case u.Name == "":
		return errors.New("a user needs a name")
	case u.Kind != UserLocal && u.Kind != UserOIDC && u.Kind != UserBreakGlass:
		return fmt.Errorf("user %s has kind %q; want %s, %s, or %s", u.Name, u.Kind, UserLocal, UserOIDC,
			UserBreakGlass)
	case (u.Kind == UserOIDC) != (u.PasswordHash == ""):
		return fmt.Errorf("user %s: a local or break-glass user has a password hash, an OIDC user has none", u.Name)
	case (u.Kind == UserOIDC) != (u.OIDCIssuer != "" && u.OIDCSubject != ""):
		return fmt.Errorf("user %s: an OIDC user, and only an OIDC user, has an issuer and a subject", u.Name)
	case u.CreatedAt.IsZero():
		return fmt.Errorf("user %s: the time it was created is missing", u.Name)
	}
	return checkTime("user "+u.Name+": the creation time", u.CreatedAt)
}

// passwordField is the additional data of a sealed password hash: the hash opens only in the row of user id. The id
// never changes, unlike the name, so a rename cannot move a sealed hash to another user.
func passwordField(id int64) string { return "users.password_hash:" + strconv.FormatInt(id, 10) }

// CreateUser stores u and returns its id. u.ID and u.Disabled are ignored: a new user is enabled.
// u.MustChangePassword is stored for a local account whose first password an admin set. The database
// refuses a second user whose name differs only in ASCII case, and a second break-glass user.
func (a *Agreed) CreateUser(ctx context.Context, u User) (int64, error) {
	if err := u.check(); err != nil {
		return 0, err
	}
	// The sealed hash binds the id of its row, so the id is picked before the insert, in the same transaction.
	var id int64
	if err := a.tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) + 1 FROM users").Scan(&id); err != nil {
		return 0, fmt.Errorf("store user %s: %w", u.Name, err)
	}
	var hash []byte
	if u.PasswordHash != "" {
		hash = sealField(a.seal, []byte(u.PasswordHash), passwordField(id))
	}
	_, err := a.tx.ExecContext(ctx, `INSERT INTO users
		(id, name, role, kind, password_hash, oidc_issuer, oidc_subject, disabled, must_change_password, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		id, u.Name, u.Role, u.Kind, hash, nullString(u.OIDCIssuer), nullString(u.OIDCSubject), u.MustChangePassword,
		micros(u.CreatedAt))
	if err != nil {
		return 0, fmt.Errorf("store user %s: %w", u.Name, err)
	}
	return id, nil
}

// SetUserRole stores the role of user id.
func (a *Agreed) SetUserRole(ctx context.Context, id int64, role string) error {
	return a.updateUser(ctx, id, "role", "UPDATE users SET role = ? WHERE id = ?", role)
}

// SetUserDisabled stores whether user id is disabled.
func (a *Agreed) SetUserDisabled(ctx context.Context, id int64, disabled bool) error {
	v := 0
	if disabled {
		v = 1
	}
	return a.updateUser(ctx, id, "state", "UPDATE users SET disabled = ? WHERE id = ?", v)
}

// SetPasswordHash stores a new password hash for user id, a local or break-glass user, and clears the mark of a
// disabled password. mustChange is true when an admin set the password, and false when the user did.
func (a *Agreed) SetPasswordHash(ctx context.Context, id int64, hash PasswordHash, mustChange bool) error {
	if hash == "" {
		return fmt.Errorf("user %d: the new password hash is empty", id)
	}
	u, err := a.User(ctx, id)
	if err != nil {
		return err
	}
	if u.Kind == UserOIDC {
		return fmt.Errorf("user %s logs in with OIDC and has no password in mirror", u.Name)
	}
	sealed := sealField(a.seal, []byte(hash), passwordField(id))
	return a.updateUser(ctx, id, "password",
		"UPDATE users SET password_hash = ?, must_change_password = ?, password_disabled = 0 WHERE id = ?", sealed,
		mustChange)
}

// SetUserLanguage stores the language choice of user id: a tag of the table user_languages, or "" for "browser".
// The foreign key refuses a tag that the table does not hold.
func (a *Agreed) SetUserLanguage(ctx context.Context, id int64, tag string) error {
	return a.updateUser(ctx, id, "language", "UPDATE users SET language = ? WHERE id = ?", nullString(tag))
}

// DisablePassword marks the password of user id, a local or break-glass user, as disabled until a new hash is set.
func (a *Agreed) DisablePassword(ctx context.Context, id int64) error {
	return a.updateUser(ctx, id, "password state", "UPDATE users SET password_disabled = 1 WHERE id = ?")
}

// updateUser runs query with args and then id, and reports a missing user.
func (a *Agreed) updateUser(ctx context.Context, id int64, what, query string, args ...any) error {
	res, err := a.tx.ExecContext(ctx, query, append(args, id)...)
	if err != nil {
		return fmt.Errorf("store the %s of user %d: %w", what, id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store the %s of user %d: %w", what, id, err)
	}
	if n == 0 {
		return fmt.Errorf("user %d: %w", id, ErrNotFound)
	}
	return nil
}

// EndSessions deletes every session of user id, on both ports, and returns how many it deleted.
func (a *Agreed) EndSessions(ctx context.Context, id int64) (int64, error) {
	res, err := a.tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", id)
	if err != nil {
		return 0, fmt.Errorf("end the sessions of user %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("end the sessions of user %d: %w", id, err)
	}
	return n, nil
}

// EnabledAdmins returns the number of enabled users with the role admin, without the break-glass admin: it is for
// emergencies, and an installation needs an admin for daily work.
func (a *Agreed) EnabledAdmins(ctx context.Context) (int, error) {
	var n int
	err := a.tx.QueryRowContext(ctx,
		"SELECT count(*) FROM users WHERE role = 'admin' AND disabled = 0 AND kind <> 'break-glass'").Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count the enabled admins: %w", err)
	}
	return n, nil
}

// User returns user id as this transaction sees it, or an error that wraps ErrNotFound.
func (a *Agreed) User(ctx context.Context, id int64) (User, error) {
	return readUser(ctx, a.tx, a.seal, "id = ?", id, fmt.Sprintf("user %d", id))
}

// User returns user id, or an error that wraps ErrNotFound.
func (s *Store) User(ctx context.Context, id int64) (User, error) {
	return readUser(ctx, s.db, s.seal, "id = ?", id, fmt.Sprintf("user %d", id))
}

// UserByName returns the user with name, compared without ASCII case as the schema does, or an error that wraps
// ErrNotFound.
func (s *Store) UserByName(ctx context.Context, name string) (User, error) {
	// The name is what someone typed into a login form, which may be a password, so the errors leave it out.
	return readUser(ctx, s.db, s.seal, "name = ?", name, "the user of a name")
}

// UserByOIDC returns the OIDC user with the issuer and the subject, the identity of OpenID Connect Core 1.0,
// section 5.7, or an error that wraps ErrNotFound. The schema keeps the pair unique.
func (s *Store) UserByOIDC(ctx context.Context, issuer, subject string) (User, error) {
	row := s.db.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE oidc_issuer = ? AND oidc_subject = ?",
		issuer, subject)
	u, err := scanUser(row, s.seal)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, fmt.Errorf("the user of an OIDC identity: %w", ErrNotFound)
	}
	if err != nil {
		return User{}, fmt.Errorf("read the user of an OIDC identity: %w", err)
	}
	return u, nil
}

const userColumns = `id, name, role, kind, password_hash, oidc_issuer, oidc_subject, disabled, must_change_password,
	password_disabled, language, created_at`

// readUser reads the user that where finds with key. what names the user in errors, never by the key itself.
func readUser(ctx context.Context, q querier, seal cipher.AEAD, where string, key any, what string) (User, error) {
	row := q.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE "+where, key)
	u, err := scanUser(row, seal)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, fmt.Errorf("%s: %w", what, ErrNotFound)
	}
	if err != nil {
		return User{}, fmt.Errorf("read %s: %w", what, err)
	}
	return u, nil
}

// Users returns every user, ordered by id.
func (s *Store) Users(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+userColumns+" FROM users ORDER BY id")
	if err != nil {
		return nil, fmt.Errorf("read the users: %w", err)
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows, s.seal)
		if err != nil {
			return nil, fmt.Errorf("read the users: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the users: %w", err)
	}
	return out, nil
}

func scanUser(row interface{ Scan(...any) error }, seal cipher.AEAD) (User, error) {
	var u User
	var hash []byte
	var issuer, subject, language sql.NullString
	var disabled, mustChange, pwDisabled int
	var created int64
	err := row.Scan(&u.ID, &u.Name, &u.Role, &u.Kind, &hash, &issuer, &subject, &disabled, &mustChange, &pwDisabled,
		&language, &created)
	if err != nil {
		return User{}, err
	}
	if hash != nil {
		plain, err := openField(seal, hash, passwordField(u.ID))
		if err != nil {
			return User{}, err
		}
		u.PasswordHash = PasswordHash(plain)
	}
	u.OIDCIssuer, u.OIDCSubject = issuer.String, subject.String
	u.Disabled = disabled != 0
	u.MustChangePassword = mustChange != 0
	u.PasswordDisabled = pwDisabled != 0
	u.Language = language.String
	u.CreatedAt = fromMicros(created)
	return u, nil
}
