// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"modernc.org/sqlite"
)

// The states of an alert.
const (
	AlertActive       = "active"
	AlertAcknowledged = "acknowledged"
	AlertCleared      = "cleared"
)

// MaxAlertEvents is the most audit log entries one alert links (docs/concepts/12-alerts-and-metrics.md, "Folding and
// limits"). The table alert_events refuses more.
const MaxAlertEvents = 100

// Alert is one row of table alerts. internal/alerts builds and checks it; the store keeps it.
type Alert struct {
	ID, Kind, Severity, Scope, Node string
	SubjectKey                      [32]byte
	// Subject is a JSON object.
	Subject              []byte
	Count                int64
	RaisedAt, LastSeenAt time.Time
	State                string
	// EndedAt is zero while the alert is active.
	EndedAt time.Time
	// AcknowledgedBy and Note are empty unless a person acknowledged the alert.
	AcknowledgedBy, Note string
	// RaiseEntryNode and RaiseEntrySeq name the audit log entry of the event that raised the alert; empty and 0
	// when it has none.
	RaiseEntryNode string
	RaiseEntrySeq  int64
}

// AlertRef names one audit log entry that an alert links.
type AlertRef struct {
	Node string
	Seq  int64
}

// AlertWriter writes the alert state in the transaction of an AuditWriter, so an alert and its audit log entries
// commit together. Its methods use no clock.
type AlertWriter struct {
	tx *sql.Tx
}

// Alerts returns the writer of the alert state in the transaction of w.
func (w *AuditWriter) Alerts() *AlertWriter { return &AlertWriter{tx: w.tx} }

const alertColumns = `id, kind, severity, scope, node, subject_key, subject, count, raised_at, last_seen_at, state,
	ended_at, acknowledged_by, note, raise_entry_node, raise_entry_seq`

// Active returns the active alert with the subject key, or ErrNotFound.
func (w *AlertWriter) Active(ctx context.Context, key [32]byte) (Alert, error) {
	return scanAlert(w.tx.QueryRowContext(ctx, "SELECT "+alertColumns+
		" FROM alerts WHERE subject_key = ? AND state = 'active' ORDER BY raised_at LIMIT 1", key[:]))
}

// Alert returns the alert with the id, or ErrNotFound.
func (w *AlertWriter) Alert(ctx context.Context, id string) (Alert, error) {
	return scanAlert(w.tx.QueryRowContext(ctx, "SELECT "+alertColumns+" FROM alerts WHERE id = ?", id))
}

// ActiveOfKind returns the active alerts of kind, the oldest first.
func (w *AlertWriter) ActiveOfKind(ctx context.Context, kind string) ([]Alert, error) {
	return alertRows(ctx, w.tx, "SELECT "+alertColumns+
		" FROM alerts WHERE kind = ? AND state = 'active' ORDER BY raised_at, id", kind)
}

// CountActive counts the active alerts of kind whose subject names mirror, or names no mirror when mirror is
// empty, without the alert of the subject key except.
func (w *AlertWriter) CountActive(ctx context.Context, kind, mirror string, except [32]byte) (int, error) {
	q := "SELECT count(*) FROM alerts WHERE kind = ? AND state = 'active' AND subject_key <> ? AND "
	args := []any{kind, except[:]}
	if mirror == "" {
		q += "json_extract(subject, '$.mirror') IS NULL"
	} else {
		q += "json_extract(subject, '$.mirror') = ?"
		args = append(args, mirror)
	}
	var n int
	if err := w.tx.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("count the active alerts of %s: %w", kind, err)
	}
	return n, nil
}

// Insert writes a new active alert with the count 1.
func (w *AlertWriter) Insert(ctx context.Context, a Alert) error {
	if err := errors.Join(checkTime("the time of the alert", a.RaisedAt),
		checkTime("the last time of the alert", a.LastSeenAt)); err != nil {
		return err
	}
	var seq sql.NullInt64
	if a.RaiseEntryNode != "" {
		seq = sql.NullInt64{Int64: a.RaiseEntrySeq, Valid: true}
	}
	_, err := w.tx.ExecContext(ctx, `INSERT INTO alerts (id, kind, severity, scope, node, subject_key, subject,
		count, raised_at, last_seen_at, state, raise_entry_node, raise_entry_seq)
		VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 'active', ?, ?)`,
		a.ID, a.Kind, a.Severity, a.Scope, a.Node, a.SubjectKey[:], string(a.Subject), micros(a.RaisedAt),
		micros(a.LastSeenAt), nullString(a.RaiseEntryNode), seq)
	if err != nil {
		return fmt.Errorf("write the alert %s: %w", a.Kind, err)
	}
	return nil
}

// Seen counts n more events of the active alert id, the last at at, and sets its severity, which never goes down.
func (w *AlertWriter) Seen(ctx context.Context, id string, at time.Time, severity string, n int64) error {
	if err := checkTime("the time of the event", at); err != nil {
		return err
	}
	return w.update(ctx, id, `UPDATE alerts SET count = count + ?, last_seen_at = max(last_seen_at, ?),
		severity = ? WHERE id = ? AND state = 'active'`, max(n, 1), micros(at), severity, id)
}

// End ends the active alert id at at: cleared, or acknowledged by by with note.
func (w *AlertWriter) End(ctx context.Context, id, state string, at time.Time, by, note string) error {
	if err := checkTime("the end of the alert", at); err != nil {
		return err
	}
	return w.update(ctx, id, `UPDATE alerts SET state = ?, ended_at = max(?, raised_at), acknowledged_by = ?,
		note = ? WHERE id = ? AND state = 'active'`, state, micros(at), nullString(by), nullString(note), id)
}

func (w *AlertWriter) update(ctx context.Context, id, query string, args ...any) error {
	res, err := w.tx.ExecContext(ctx, query, args...)
	n, err := affected(res, err, "the alert")
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("the alert %s is not active: %w", id, ErrNotFound)
	}
	return nil
}

// Link links the audit log entry ref to the alert id. It reports false and writes nothing when the alert links
// MaxAlertEvents entries already, or links ref.
func (w *AlertWriter) Link(ctx context.Context, id string, ref AlertRef) (bool, error) {
	var n int
	if err := w.tx.QueryRowContext(ctx, "SELECT count(*) FROM alert_events WHERE alert_id = ?", id).
		Scan(&n); err != nil {
		return false, fmt.Errorf("count the events of the alert: %w", err)
	}
	if n >= MaxAlertEvents {
		return false, nil
	}
	res, err := w.tx.ExecContext(ctx, `INSERT INTO alert_events (alert_id, audit_entry_node, audit_entry_seq)
		VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, id, ref.Node, ref.Seq)
	n64, err := affected(res, err, "an event of the alert")
	return n64 == 1, err
}

// AddCause records the principal actor as the cause of an event of the alert id; a cause already there stays.
func (w *AlertWriter) AddCause(ctx context.Context, id, actor string) error {
	_, err := w.tx.ExecContext(ctx, "INSERT INTO alert_causes (alert_id, actor) VALUES (?, ?) ON CONFLICT DO NOTHING",
		id, actor)
	if err != nil {
		return fmt.Errorf("write the cause of the alert: %w", err)
	}
	return nil
}

// Causes returns the principals that caused an event of the alert id, in order.
func (w *AlertWriter) Causes(ctx context.Context, id string) ([]string, error) {
	rows, err := w.tx.QueryContext(ctx, "SELECT actor FROM alert_causes WHERE alert_id = ? ORDER BY actor", id)
	if err != nil {
		return nil, fmt.Errorf("read the causes of the alert: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("read the causes of the alert: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Alert returns the alert with the id, or ErrNotFound.
func (s *Store) Alert(ctx context.Context, id string) (Alert, error) {
	return scanAlert(s.db.QueryRowContext(ctx, "SELECT "+alertColumns+" FROM alerts WHERE id = ?", id))
}

// AlertFilter selects alerts. Empty fields and zero times select every alert.
type AlertFilter struct {
	State, Kind string
	// Since and Until bound the time an alert was raised: Since included, Until excluded.
	Since, Until time.Time
}

// AlertCursor is the last alert of the page before: its raise time and its id. The zero cursor reads the first page.
type AlertCursor struct {
	RaisedAt time.Time
	ID       string
}

// Alerts returns at most limit alerts of f after c, the newest first, by the raise time and then the id.
func (s *Store) Alerts(ctx context.Context, f AlertFilter, c AlertCursor, limit int) ([]Alert, error) {
	var where []string
	var args []any
	add := func(cond string, v any) { where, args = append(where, cond), append(args, v) }
	if f.State != "" {
		add("state = ?", f.State)
	}
	if f.Kind != "" {
		add("kind = ?", f.Kind)
	}
	if !f.Since.IsZero() {
		add("raised_at >= ?", micros(f.Since))
	}
	if !f.Until.IsZero() {
		add("raised_at < ?", micros(f.Until))
	}
	if c.ID != "" {
		where = append(where, "(raised_at < ? OR (raised_at = ? AND id < ?))")
		args = append(args, micros(c.RaisedAt), micros(c.RaisedAt), c.ID)
	}
	q := "SELECT " + alertColumns + " FROM alerts"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit)
	return alertRows(ctx, s.db, q+" ORDER BY raised_at DESC, id DESC LIMIT ?", args...)
}

// activeOf selects the active cluster alerts and the active node alerts of a node.
const activeOf = "state = 'active' AND (scope = 'cluster' OR node = ?)"

// ActiveAlerts returns at most limit of the active cluster alerts and the active node alerts of node, the most
// severe first, then the oldest.
func (s *Store) ActiveAlerts(ctx context.Context, node string, limit int) ([]Alert, error) {
	return alertRows(ctx, s.db, "SELECT "+alertColumns+" FROM alerts WHERE "+activeOf+
		" ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, raised_at, id LIMIT ?",
		node, limit)
}

// AlertCount counts the active alerts of one kind and severity, with the time of the newest raise among them.
type AlertCount struct {
	Kind, Severity string
	Count          int
	Newest         time.Time
}

// ActiveCounts counts the active alerts that ActiveAlerts reads, by kind and severity. It reads one row for each
// kind and severity, however many alerts are active.
func (s *Store) ActiveCounts(ctx context.Context, node string) ([]AlertCount, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT kind, severity, count(*), max(raised_at) FROM alerts WHERE "+
		activeOf+" GROUP BY kind, severity ORDER BY kind, severity", node)
	if err != nil {
		return nil, fmt.Errorf("count the active alerts: %w", err)
	}
	defer rows.Close()
	var out []AlertCount
	for rows.Next() {
		var c AlertCount
		var newest int64
		if err := rows.Scan(&c.Kind, &c.Severity, &c.Count, &newest); err != nil {
			return nil, fmt.Errorf("count the active alerts: %w", err)
		}
		c.Newest = fromMicros(newest)
		out = append(out, c)
	}
	return out, rows.Err()
}

// LastEnded returns, for each kind, the time the newest alert of the cluster or of node that ended, ended.
func (s *Store) LastEnded(ctx context.Context, node string) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, max(ended_at) FROM alerts
		WHERE state <> 'active' AND (scope = 'cluster' OR node = ?) GROUP BY kind`, node)
	if err != nil {
		return nil, fmt.Errorf("read the ends of the alerts: %w", err)
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var kind string
		var ended int64
		if err := rows.Scan(&kind, &ended); err != nil {
			return nil, fmt.Errorf("read the ends of the alerts: %w", err)
		}
		out[kind] = fromMicros(ended)
	}
	return out, rows.Err()
}

// sqliteConstraint is the primary result code of a write that a rule of the schema refused: a CHECK, a unique
// index, a foreign key, or a trigger that aborts (https://www.sqlite.org/rescode.html#constraint).
const sqliteConstraint = 19

// IsConstraint reports whether err is a write that a rule of the schema refused. The same write fails again on
// every retry.
func IsConstraint(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && e.Code()&0xff == sqliteConstraint
}

// AlertEvents returns the audit log entries that the alert id links, in the order of their node and number.
func (s *Store) AlertEvents(ctx context.Context, id string) ([]AlertRef, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT audit_entry_node, audit_entry_seq FROM alert_events
		WHERE alert_id = ? ORDER BY audit_entry_node, audit_entry_seq`, id)
	if err != nil {
		return nil, fmt.Errorf("read the events of the alert: %w", err)
	}
	defer rows.Close()
	var out []AlertRef
	for rows.Next() {
		var r AlertRef
		if err := rows.Scan(&r.Node, &r.Seq); err != nil {
			return nil, fmt.Errorf("read the events of the alert: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteEndedAlerts deletes the alerts that ended before before, with their links and causes, and returns how many
// it deleted. Their audit log entries stay.
func (s *Store) DeleteEndedAlerts(ctx context.Context, before time.Time) (int64, error) {
	if err := checkTime("the end of the kept alerts", before); err != nil {
		return 0, err
	}
	var n int64
	err := s.inTx(ctx, "the deletion of ended alerts", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM alerts WHERE state <> 'active' AND ended_at < ?",
			micros(before))
		n, err = affected(res, err, "the ended alerts")
		return err
	})
	return n, err
}

func alertRows(ctx context.Context, q queryer, query string, args ...any) ([]Alert, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("read the alerts: %w", err)
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the alerts: %w", err)
	}
	return out, nil
}

func scanAlert(row scanner) (Alert, error) {
	var a Alert
	var key []byte
	var subject string
	var raised, seen int64
	var ended, seq sql.NullInt64
	var by, note, entryNode sql.NullString
	err := row.Scan(&a.ID, &a.Kind, &a.Severity, &a.Scope, &a.Node, &key, &subject, &a.Count, &raised, &seen,
		&a.State, &ended, &by, &note, &entryNode, &seq)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Alert{}, ErrNotFound
	case err != nil:
		return Alert{}, fmt.Errorf("read an alert: %w", err)
	case len(key) != len(a.SubjectKey):
		return Alert{}, fmt.Errorf("the alert %s has a subject key of %d bytes", a.ID, len(key))
	}
	copy(a.SubjectKey[:], key)
	a.Subject, a.RaisedAt, a.LastSeenAt = []byte(subject), fromMicros(raised), fromMicros(seen)
	if ended.Valid {
		a.EndedAt = fromMicros(ended.Int64)
	}
	a.AcknowledgedBy, a.Note, a.RaiseEntryNode, a.RaiseEntrySeq = by.String, note.String, entryNode.String, seq.Int64
	return a, nil
}
