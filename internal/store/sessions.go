// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// The ports a session is bound to (docs/concepts/05-roles-and-auth.md, "Sessions").
const (
	SessionUserPort  = "user"
	SessionAdminPort = "admin"
)

// Session is a row of the sessions table, agreed state, with the last request of the session on this node, node
// state. The store keeps the SHA-256 of the session id, never the id. Errors name no hash.
type Session struct {
	IDSHA256 [32]byte
	UserID   int64
	// Port is the port whose login created the session: user or admin.
	Port      string
	CreatedAt time.Time
	// ExpiresAt is the end of the session whatever its use: auth.max_session_age after the login, or less.
	ExpiresAt time.Time
	// LastSeen is the last request of the session that this node recorded; zero when it recorded none.
	LastSeen time.Time
}

func (s Session) check() error {
	switch {
	case s.IDSHA256 == [32]byte{}:
		return errors.New("a session needs the hash of its id")
	case s.UserID < 1:
		return errors.New("a session needs a user")
	case s.Port != SessionUserPort && s.Port != SessionAdminPort:
		return fmt.Errorf("a session is bound to the user or admin port, not %q", s.Port)
	case !s.ExpiresAt.After(s.CreatedAt):
		return errors.New("a session must end after its login")
	case !s.LastSeen.IsZero():
		return errors.New("a new session has no last request; this node records it")
	}
	if err := checkTime("the login time of a session", s.CreatedAt); err != nil {
		return err
	}
	return checkTime("the end of a session", s.ExpiresAt)
}

// CreateSession stores the new session s. The schema refuses an id hash that exists.
func (a *Agreed) CreateSession(ctx context.Context, s Session) error {
	if err := s.check(); err != nil {
		return err
	}
	_, err := a.tx.ExecContext(ctx,
		"INSERT INTO sessions (id_sha256, user_id, port, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
		s.IDSHA256[:], s.UserID, s.Port, micros(s.CreatedAt), micros(s.ExpiresAt))
	if err != nil {
		return fmt.Errorf("store a session of user %d: %w", s.UserID, err)
	}
	return nil
}

// EndSession deletes the session with the id hash sum, and with it the last request this node recorded. It reports
// whether the session existed.
func (a *Agreed) EndSession(ctx context.Context, sum [32]byte) (bool, error) {
	res, err := a.tx.ExecContext(ctx, "DELETE FROM sessions WHERE id_sha256 = ?", sum[:])
	if err != nil {
		return false, fmt.Errorf("end a session: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("end a session: %w", err)
	}
	return n == 1, nil
}

const sessionColumns = `s.id_sha256, s.user_id, s.port, s.created_at, s.expires_at, l.last_seen_at
	FROM sessions s LEFT JOIN session_last_seen l ON l.id_sha256 = s.id_sha256`

// Session returns the session with the id hash sum, or an error that wraps ErrNotFound.
func (s *Store) Session(ctx context.Context, sum [32]byte) (Session, error) {
	row := s.db.QueryRowContext(ctx, "SELECT "+sessionColumns+" WHERE s.id_sha256 = ?", sum[:])
	out, err := scanSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, fmt.Errorf("session: %w", ErrNotFound)
	}
	if err != nil {
		return Session{}, fmt.Errorf("read a session: %w", err)
	}
	return out, nil
}

// Sessions returns every session, ordered by login time and then by user. A session table holds the browsers that
// are logged in now, which a sweep keeps short, so it is read whole.
func (s *Store) Sessions(ctx context.Context) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+sessionColumns+" ORDER BY s.created_at, s.user_id, s.id_sha256")
	if err != nil {
		return nil, fmt.Errorf("read the sessions: %w", err)
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		v, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("read the sessions: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the sessions: %w", err)
	}
	return out, nil
}

func scanSession(row interface{ Scan(...any) error }) (Session, error) {
	var out Session
	var sum []byte
	var created, expires int64
	var seen sql.NullInt64
	if err := row.Scan(&sum, &out.UserID, &out.Port, &created, &expires, &seen); err != nil {
		return Session{}, err
	}
	// The schema allows only 32 bytes.
	if len(sum) != len(out.IDSHA256) {
		return Session{}, fmt.Errorf("a session id hash has %d bytes", len(sum))
	}
	copy(out.IDSHA256[:], sum)
	out.CreatedAt, out.ExpiresAt = fromMicros(created), fromMicros(expires)
	if seen.Valid {
		out.LastSeen = fromMicros(seen.Int64)
	}
	return out, nil
}

// SessionSeen records at as the last request of the session with the id hash sum on this node: node state, written
// without a command. A time before the one recorded changes nothing, so a clock that steps back never makes a
// session look older than it is. A session that ended in the meantime gets no row.
func (s *Store) SessionSeen(ctx context.Context, sum [32]byte, at time.Time) error {
	if err := checkTime("the last request of a session", at); err != nil {
		return err
	}
	err := s.execWrite(ctx, `INSERT INTO session_last_seen (id_sha256, last_seen_at)
		SELECT id_sha256, ? FROM sessions WHERE id_sha256 = ?
		ON CONFLICT (id_sha256) DO UPDATE SET last_seen_at = max(last_seen_at, excluded.last_seen_at)`,
		micros(at), sum[:])
	if err != nil {
		return fmt.Errorf("record the last request of a session: %w", err)
	}
	return nil
}

// SessionsOf returns the sessions of user id as this transaction sees them, the newest login first, without their
// last requests.
func (a *Agreed) SessionsOf(ctx context.Context, id int64) ([]Session, error) {
	rows, err := a.tx.QueryContext(ctx, `SELECT id_sha256, user_id, port, created_at, expires_at, NULL
		FROM sessions WHERE user_id = ? ORDER BY created_at DESC, id_sha256`, id)
	if err != nil {
		return nil, fmt.Errorf("read the sessions of user %d: %w", id, err)
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		v, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("read the sessions of user %d: %w", id, err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the sessions of user %d: %w", id, err)
	}
	return out, nil
}

// SessionCut names the sessions that are over at Now: past their end, logged in before CreatedBefore, or without a
// request since IdleBefore; for the break-glass admin the two times of its shorter limits.
type SessionCut struct {
	Now                     time.Time
	CreatedBefore           time.Time
	IdleBefore              time.Time
	BreakGlassCreatedBefore time.Time
	BreakGlassIdleBefore    time.Time
}

// EndSessionsOver deletes, in one statement, every session that cut names as over, and returns how many it deleted.
// The last request is the one this node recorded, or the login.
func (a *Agreed) EndSessionsOver(ctx context.Context, cut SessionCut) (int64, error) {
	for _, t := range []time.Time{cut.Now, cut.CreatedBefore, cut.IdleBefore, cut.BreakGlassCreatedBefore,
		cut.BreakGlassIdleBefore} {
		if err := checkTime("the end of a sweep of sessions", t); err != nil {
			return 0, err
		}
	}
	res, err := a.tx.ExecContext(ctx, `DELETE FROM sessions WHERE id_sha256 IN (
		SELECT s.id_sha256 FROM sessions s
		JOIN users u ON u.id = s.user_id
		LEFT JOIN session_last_seen l ON l.id_sha256 = s.id_sha256
		WHERE s.expires_at <= :now
		OR s.created_at <= :created
		OR max(s.created_at, coalesce(l.last_seen_at, 0)) <= :idle
		OR (u.kind = 'break-glass' AND (s.created_at <= :bg_created
			OR max(s.created_at, coalesce(l.last_seen_at, 0)) <= :bg_idle)))`,
		sql.Named("now", micros(cut.Now)), sql.Named("created", micros(cut.CreatedBefore)),
		sql.Named("idle", micros(cut.IdleBefore)), sql.Named("bg_created", micros(cut.BreakGlassCreatedBefore)),
		sql.Named("bg_idle", micros(cut.BreakGlassIdleBefore)))
	return affected(res, err, "end the sessions that are over")
}

// EndSessionsOfKind deletes every session of the users of kind, and returns how many it deleted.
func (a *Agreed) EndSessionsOfKind(ctx context.Context, kind string) (int64, error) {
	res, err := a.tx.ExecContext(ctx,
		"DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE kind = ?)", kind)
	return affected(res, err, "end the sessions of "+kind+" users")
}

// affected returns the rows that the statement of res deleted, or the error of the statement, named by what.
func affected(res sql.Result, err error, what string) (int64, error) {
	if err != nil {
		return 0, fmt.Errorf("%s: %w", what, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("%s: %w", what, err)
	}
	return n, nil
}
