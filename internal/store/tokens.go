// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"
)

// ErrRevoked means a token has a revocation already. A revocation is written once and never moved.
var ErrRevoked = errors.New("the token is revoked already")

// ErrRotated means a token was rotated already. A rotation is written once.
var ErrRotated = errors.New("the token was rotated already")

// Token is a row of the tokens table with its scopes. The store keeps the SHA-256 of the secret, never the secret.
type Token struct {
	ID string
	// Kind is pull or api.
	Kind string
	Name string
	// OwnerID is the user the token belongs to; 0 for a machine token.
	OwnerID      int64
	SecretSHA256 [32]byte
	// CreatedBy names who created the token, as an actor column does.
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	// RevokedAt is zero while the token is not revoked.
	RevokedAt time.Time
	// RotatedFrom is the id of the token this one replaced by rotation.
	RotatedFrom string
	// ReplacedBy is the successor of a rotated token, and GraceUntil the end of its overlap; both are empty until a
	// rotation.
	ReplacedBy string
	GraceUntil time.Time
	// Scopes are sorted. They are fixed when the token is created.
	Scopes []string
	// Mirrors limit a pull token to these mirrors, sorted; empty means every mirror. They are fixed when the token
	// is created.
	Mirrors []string
}

func (t Token) check() error {
	switch {
	case t.ID == "" || t.Name == "":
		return errors.New("a token needs an id and a name")
	case t.Kind != "pull" && t.Kind != "api":
		return fmt.Errorf("token %s has kind %q; want pull or api", t.ID, t.Kind)
	case t.SecretSHA256 == [32]byte{}:
		return fmt.Errorf("token %s: the hash of the secret is missing", t.ID)
	case t.CreatedBy == "":
		return fmt.Errorf("token %s: who created it is missing", t.ID)
	case len(t.Scopes) == 0:
		return fmt.Errorf("token %s has no scope", t.ID)
	case !t.RevokedAt.IsZero() || t.ReplacedBy != "" || !t.GraceUntil.IsZero():
		return fmt.Errorf("token %s: a new token is not revoked or rotated", t.ID)
	case !t.ExpiresAt.After(t.CreatedAt):
		return fmt.Errorf("token %s: the expiry must come after the creation", t.ID)
	}
	if err := checkTime("token "+t.ID+": the creation time", t.CreatedAt); err != nil {
		return err
	}
	return checkTime("token "+t.ID+": the expiry", t.ExpiresAt)
}

// CreateToken stores t with its scopes and mirrors. The schema refuses a scope that does not fit the kind and the
// owner, mirrors on an API token, and a used id or secret.
func (a *Agreed) CreateToken(ctx context.Context, t Token) error {
	if err := t.check(); err != nil {
		return err
	}
	var owner sql.NullInt64
	if t.OwnerID != 0 {
		owner = sql.NullInt64{Int64: t.OwnerID, Valid: true}
	}
	// scopes_open = 1 lets this transaction write the scopes; it is closed below, before the commit.
	_, err := a.tx.ExecContext(ctx, `INSERT INTO tokens (id, kind, name, owner_id, secret_sha256, created_by,
		created_at, expires_at, rotated_from, scopes_open) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
		t.ID, t.Kind, t.Name, owner, t.SecretSHA256[:], t.CreatedBy, micros(t.CreatedAt), micros(t.ExpiresAt),
		nullString(t.RotatedFrom))
	if err != nil {
		return fmt.Errorf("store token %s: %w", t.ID, err)
	}
	for _, sc := range t.Scopes {
		if _, err := a.tx.ExecContext(ctx, "INSERT INTO token_scopes (token_id, scope) VALUES (?, ?)",
			t.ID, sc); err != nil {
			return fmt.Errorf("store scope %q of token %s: %w", sc, t.ID, err)
		}
	}
	for _, m := range t.Mirrors {
		if _, err := a.tx.ExecContext(ctx, "INSERT INTO token_mirrors (token_id, mirror) VALUES (?, ?)",
			t.ID, m); err != nil {
			return fmt.Errorf("store mirror %q of token %s: %w", m, t.ID, err)
		}
	}
	if _, err := a.tx.ExecContext(ctx, "UPDATE tokens SET scopes_open = NULL WHERE id = ?", t.ID); err != nil {
		return fmt.Errorf("close the scopes of token %s: %w", t.ID, err)
	}
	return nil
}

// RevokeToken writes the revocation of token id at the time at, also during the overlap of a rotation. It returns an
// error that wraps ErrRevoked when the token has a revocation, and ErrNotFound when it does not exist.
func (a *Agreed) RevokeToken(ctx context.Context, id string, at time.Time) error {
	if err := checkTime("token "+id+": the revocation", at); err != nil {
		return err
	}
	t, err := a.Token(ctx, id)
	if err != nil {
		return err
	}
	if !t.RevokedAt.IsZero() {
		return fmt.Errorf("token %s: %w at %s", id, ErrRevoked, t.RevokedAt.Format(time.RFC3339))
	}
	// A time before the creation, such as from a clock that runs behind, counts as the creation: the token is
	// revoked either way, and the schema refuses an earlier time.
	if at.Before(t.CreatedAt) {
		at = t.CreatedAt
	}
	if _, err := a.tx.ExecContext(ctx, "UPDATE tokens SET revoked_at = ? WHERE id = ?", micros(at), id); err != nil {
		return fmt.Errorf("revoke token %s: %w", id, err)
	}
	return nil
}

// RevokeTokensOf revokes every token of user owner that is not revoked yet and returns their ids in order, so the
// caller can write an audit log entry for each. A token created after at, such as by a clock that ran ahead, counts
// as revoked at its creation, as in RevokeToken.
func (a *Agreed) RevokeTokensOf(ctx context.Context, owner int64, at time.Time) ([]string, error) {
	if err := checkTime(fmt.Sprintf("the tokens of user %d: the revocation", owner), at); err != nil {
		return nil, err
	}
	rows, err := a.tx.QueryContext(ctx, `UPDATE tokens SET revoked_at = MAX(?, created_at)
		WHERE owner_id = ? AND revoked_at IS NULL RETURNING id`, micros(at), owner)
	if err != nil {
		return nil, fmt.Errorf("revoke the tokens of user %d: %w", owner, err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("revoke the tokens of user %d: %w", owner, err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("revoke the tokens of user %d: %w", owner, err)
	}
	// RETURNING gives the rows in no fixed order (https://www.sqlite.org/lang_returning.html).
	slices.Sort(ids)
	return ids, nil
}

// MarkRotated writes the rotation of token id: its successor next, which exists already, and the end of its
// overlap. It returns an error that wraps ErrRotated when the token was rotated, and ErrNotFound when it does not
// exist.
func (a *Agreed) MarkRotated(ctx context.Context, id, next string, graceUntil time.Time) error {
	if err := checkTime("token "+id+": the end of the overlap", graceUntil); err != nil {
		return err
	}
	t, err := a.Token(ctx, id)
	if err != nil {
		return err
	}
	if t.ReplacedBy != "" {
		return fmt.Errorf("token %s: %w by %s", id, ErrRotated, t.ReplacedBy)
	}
	if graceUntil.Before(t.CreatedAt) {
		graceUntil = t.CreatedAt
	}
	_, err = a.tx.ExecContext(ctx, "UPDATE tokens SET replaced_by = ?, grace_until = ? WHERE id = ?", next,
		micros(graceUntil), id)
	if err != nil {
		return fmt.Errorf("rotate token %s: %w", id, err)
	}
	return nil
}

// Token returns token id as this transaction sees it, or an error that wraps ErrNotFound.
func (a *Agreed) Token(ctx context.Context, id string) (Token, error) {
	return readToken(ctx, a.tx, id)
}

// Token returns token id with its scopes, or an error that wraps ErrNotFound.
func (s *Store) Token(ctx context.Context, id string) (Token, error) {
	return readToken(ctx, s.db, id)
}

// queryer is what the pool and *sql.Tx have in common for a read of several rows.
type queryer interface {
	querier
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

const tokenColumns = `id, kind, name, owner_id, secret_sha256, created_by, created_at, expires_at, revoked_at,
	rotated_from, replaced_by, grace_until`

func readToken(ctx context.Context, q queryer, id string) (Token, error) {
	row := q.QueryRowContext(ctx, "SELECT "+tokenColumns+" FROM tokens WHERE id = ?", id)
	t, err := scanToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, fmt.Errorf("token %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return Token{}, fmt.Errorf("read token %s: %w", id, err)
	}
	if err := readLists(ctx, q, &t); err != nil {
		return Token{}, err
	}
	return t, nil
}

// readLists reads the scopes and the mirrors of t.
func readLists(ctx context.Context, q queryer, t *Token) error {
	var err error
	if t.Scopes, err = readList(ctx, q, "scope", "token_scopes", t.ID); err != nil {
		return err
	}
	t.Mirrors, err = readList(ctx, q, "mirror", "token_mirrors", t.ID)
	return err
}

// readList reads column of table for token id, sorted. column and table are constants of this file.
func readList(ctx context.Context, q queryer, column, table, id string) ([]string, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+column+" FROM "+table+" WHERE token_id = ? ORDER BY "+column, id)
	if err != nil {
		return nil, fmt.Errorf("read the %ss of token %s: %w", column, id, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("read the %ss of token %s: %w", column, id, err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the %ss of token %s: %w", column, id, err)
	}
	return out, nil
}

// Tokens returns every token with its scopes, expired and revoked ones included, ordered by creation time and id.
func (s *Store) Tokens(ctx context.Context) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+tokenColumns+" FROM tokens ORDER BY created_at, id")
	if err != nil {
		return nil, fmt.Errorf("read the tokens: %w", err)
	}
	var out []Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("read the tokens: %w", err)
		}
		out = append(out, t)
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil {
		return nil, fmt.Errorf("read the tokens: %w", err)
	}
	// The scopes and mirrors are read after the rows are closed: the pool has few connections, and a second open query would
	// take one more.
	for i := range out {
		if err := readLists(ctx, s.db, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func scanToken(row interface{ Scan(...any) error }) (Token, error) {
	var t Token
	var owner, revoked, grace sql.NullInt64
	var rotated, replaced sql.NullString
	var sum []byte
	var created, expires int64
	err := row.Scan(&t.ID, &t.Kind, &t.Name, &owner, &sum, &t.CreatedBy, &created, &expires, &revoked, &rotated,
		&replaced, &grace)
	if err != nil {
		return Token{}, err
	}
	// The schema allows only 32 bytes.
	copy(t.SecretSHA256[:], sum)
	t.OwnerID = owner.Int64
	t.CreatedAt, t.ExpiresAt = fromMicros(created), fromMicros(expires)
	if revoked.Valid {
		t.RevokedAt = fromMicros(revoked.Int64)
	}
	t.RotatedFrom, t.ReplacedBy = rotated.String, replaced.String
	if grace.Valid {
		t.GraceUntil = fromMicros(grace.Int64)
	}
	return t, nil
}

// CountExpiring counts the machine tokens in force at now that expire by until: not revoked, not replaced by a
// rotation, and not expired. It reads one count, for the metrics (docs/concepts/12-alerts-and-metrics.md).
func (s *Store) CountExpiring(ctx context.Context, now, until time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM tokens WHERE owner_id IS NULL AND revoked_at IS NULL
		AND replaced_by IS NULL AND expires_at > ? AND expires_at <= ?`, micros(now), micros(until)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count the expiring tokens: %w", err)
	}
	return n, nil
}
