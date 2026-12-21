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
)

// Pin is a pin of the database: it keeps the blobs of a package, or of one version, of one mirror from eviction
// (docs/concepts/09-storage-and-cache.md, "Pins"). The store checks the form that the schema fixes; the caller
// checks the name and the version by the rules of the package type.
type Pin struct {
	ID     int64
	Mirror string
	// Type is the package type of the mirror when the pin was added.
	Type    string
	Package string
	// Version is one exact version, or empty for every cached version.
	Version string
	// PinnedBy is the actor that added the pin, in the form of the audit log; PinnedAt is the time of the call.
	PinnedBy string
	PinnedAt time.Time
}

func (p Pin) check() error {
	switch {
	case p.Mirror == "" || p.Type == "" || p.Package == "" || p.PinnedBy == "":
		return errors.New("a pin needs a mirror, a package type, a package, and the actor that added it")
	case strings.Contains(p.Package, "*"):
		return errors.New("a pin names one package, never a prefix")
	case p.PinnedAt.IsZero():
		return errors.New("a pin needs the time it was added")
	}
	return checkTime("the time of the pin", p.PinnedAt)
}

const pinColumns = "id, mirror, type, package, ifnull(version, ''), pinned_by, pinned_at"

// MaxPinsPerMirror is the most pins one mirror holds; the schema refuses more as well. It is the bound of the lists
// of entries (MaxEntriesPerScope).
const MaxPinsPerMirror = MaxEntriesPerScope

// AddPin adds p and returns it with its id. The schema refuses a pin whose mirror, package, and version another pin
// has.
func (a *Agreed) AddPin(ctx context.Context, p Pin) (Pin, error) {
	if err := p.check(); err != nil {
		return Pin{}, err
	}
	res, err := a.tx.ExecContext(ctx, "INSERT INTO pins (mirror, type, package, version, pinned_by, pinned_at) "+
		"VALUES (?, ?, ?, ?, ?, ?)", p.Mirror, p.Type, p.Package, nullable(p.Version), p.PinnedBy, micros(p.PinnedAt))
	if err == nil {
		p.ID, err = res.LastInsertId()
	}
	if err != nil {
		return Pin{}, fmt.Errorf("add a pin: %w", err)
	}
	p.PinnedAt = fromMicros(micros(p.PinnedAt))
	return p, nil
}

// nullable is NULL for the empty text, the form of an optional column.
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// CountPins returns the number of pins of mirror, in the transaction of a.
func (a *Agreed) CountPins(ctx context.Context, mirror string) (int, error) {
	var n int
	if err := a.tx.QueryRowContext(ctx, "SELECT count(*) FROM pins WHERE mirror = ?", mirror).Scan(&n); err != nil {
		return 0, fmt.Errorf("count the pins: %w", err)
	}
	return n, nil
}

// RemovePin removes the pin id. It returns an error that wraps ErrNotFound when there is no such pin.
func (a *Agreed) RemovePin(ctx context.Context, id int64) error {
	return removeRow(ctx, a.tx, "pins", "pin", id)
}

// removeRow deletes the row id of table, whose name never comes from a caller.
func removeRow(ctx context.Context, tx *sql.Tx, table, what string, id int64) error {
	res, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("remove %s %d: %w", what, id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("remove %s %d: %w", what, id, err)
	}
	if n == 0 {
		return fmt.Errorf("%s %d: %w", what, id, ErrNotFound)
	}
	return nil
}

// Pin returns the pin id in the transaction of a, or an error that wraps ErrNotFound.
func (a *Agreed) Pin(ctx context.Context, id int64) (Pin, error) { return readPin(ctx, a.tx, id) }

// Pins returns the pins of mirror in the transaction of a, as Store.Pins does.
func (a *Agreed) Pins(ctx context.Context, mirror string) ([]Pin, error) {
	return readPins(ctx, a.tx, mirror)
}

// Pin returns the pin id, or an error that wraps ErrNotFound.
func (s *Store) Pin(ctx context.Context, id int64) (Pin, error) { return readPin(ctx, s.db, id) }

// Pins returns the pins of mirror, or of every mirror for the empty name, ordered by id.
func (s *Store) Pins(ctx context.Context, mirror string) ([]Pin, error) {
	return readPins(ctx, s.db, mirror)
}

func readPin(ctx context.Context, q queryer, id int64) (Pin, error) {
	p, err := scanPin(q.QueryRowContext(ctx, "SELECT "+pinColumns+" FROM pins WHERE id = ?", id))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Pin{}, fmt.Errorf("pin %d: %w", id, ErrNotFound)
	case err != nil:
		return Pin{}, fmt.Errorf("read pin %d: %w", id, err)
	}
	return p, nil
}

func readPins(ctx context.Context, q queryer, mirror string) ([]Pin, error) {
	query, args := "SELECT "+pinColumns+" FROM pins", []any{}
	if mirror != "" {
		query += " WHERE mirror = ?"
		args = append(args, mirror)
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY id", args...)
	if err != nil {
		return nil, fmt.Errorf("read the pins: %w", err)
	}
	defer rows.Close()
	var out []Pin
	for rows.Next() {
		p, err := scanPin(rows)
		if err != nil {
			return nil, fmt.Errorf("read the pins: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the pins: %w", err)
	}
	return out, nil
}

func scanPin(row interface{ Scan(...any) error }) (Pin, error) {
	var p Pin
	var at int64
	if err := row.Scan(&p.ID, &p.Mirror, &p.Type, &p.Package, &p.Version, &p.PinnedBy, &at); err != nil {
		return Pin{}, err
	}
	p.PinnedAt = fromMicros(at)
	return p, nil
}

// Namespace is a private namespace of the database: an exact name, or a prefix that ends in "*", of one package type
// (types.<type>.private_namespaces). It adds to the namespaces of the config file.
type Namespace struct {
	ID        int64
	Type      string
	Namespace string
	// CreatedBy is the actor that declared it, in the form of the audit log; CreatedAt is the time of the call.
	CreatedBy string
	CreatedAt time.Time
}

func (n Namespace) check() error {
	switch {
	case n.Type == "" || n.Namespace == "" || n.CreatedBy == "":
		return errors.New("a private namespace needs a package type, a name, and the actor that declared it")
	case n.CreatedAt.IsZero():
		return errors.New("a private namespace needs the time it was declared")
	}
	return checkTime("the time of the private namespace", n.CreatedAt)
}

const namespaceColumns = "id, type, namespace, created_by, created_at"

// MaxNamespacesPerType is the most private namespaces of the database on one package type; the schema refuses more
// as well. It is the bound of the lists of entries (MaxEntriesPerScope).
const MaxNamespacesPerType = MaxEntriesPerScope

// AddNamespace adds n and returns it with its id. The schema refuses a namespace that the package type holds
// already. It counts a change of the database part of the policy, as an entry does.
func (a *Agreed) AddNamespace(ctx context.Context, n Namespace) (Namespace, error) {
	if err := n.check(); err != nil {
		return Namespace{}, err
	}
	res, err := a.tx.ExecContext(ctx, "INSERT INTO private_namespaces (type, namespace, created_by, created_at) "+
		"VALUES (?, ?, ?, ?)", n.Type, n.Namespace, n.CreatedBy, micros(n.CreatedAt))
	if err == nil {
		n.ID, err = res.LastInsertId()
	}
	if err == nil {
		err = a.countEntryChange(ctx)
	}
	if err != nil {
		return Namespace{}, fmt.Errorf("add a private namespace: %w", err)
	}
	n.CreatedAt = fromMicros(micros(n.CreatedAt))
	return n, nil
}

// CountNamespaces returns the number of private namespaces of the package type typ, in the transaction of a.
func (a *Agreed) CountNamespaces(ctx context.Context, typ string) (int, error) {
	var n int
	err := a.tx.QueryRowContext(ctx, "SELECT count(*) FROM private_namespaces WHERE type = ?", typ).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count the private namespaces: %w", err)
	}
	return n, nil
}

// RemoveNamespace removes the private namespace id. It returns an error that wraps ErrNotFound when there is no
// such namespace.
func (a *Agreed) RemoveNamespace(ctx context.Context, id int64) error {
	if err := removeRow(ctx, a.tx, "private_namespaces", "private namespace", id); err != nil {
		return err
	}
	if err := a.countEntryChange(ctx); err != nil {
		return fmt.Errorf("remove private namespace %d: %w", id, err)
	}
	return nil
}

// Namespace returns the private namespace id in the transaction of a, or an error that wraps ErrNotFound.
func (a *Agreed) Namespace(ctx context.Context, id int64) (Namespace, error) {
	return readNamespace(ctx, a.tx, id)
}

// Namespaces returns every private namespace in the transaction of a, as Store.Namespaces does.
func (a *Agreed) Namespaces(ctx context.Context) ([]Namespace, error) {
	return readNamespaces(ctx, a.tx)
}

// Namespace returns the private namespace id, or an error that wraps ErrNotFound.
func (s *Store) Namespace(ctx context.Context, id int64) (Namespace, error) {
	return readNamespace(ctx, s.db, id)
}

// Namespaces returns every private namespace of the database, ordered by id.
func (s *Store) Namespaces(ctx context.Context) ([]Namespace, error) {
	return readNamespaces(ctx, s.db)
}

func readNamespace(ctx context.Context, q queryer, id int64) (Namespace, error) {
	n, err := scanNamespace(q.QueryRowContext(ctx, "SELECT "+namespaceColumns+" FROM private_namespaces WHERE id = ?",
		id))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Namespace{}, fmt.Errorf("private namespace %d: %w", id, ErrNotFound)
	case err != nil:
		return Namespace{}, fmt.Errorf("read private namespace %d: %w", id, err)
	}
	return n, nil
}

func readNamespaces(ctx context.Context, q queryer) ([]Namespace, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+namespaceColumns+" FROM private_namespaces ORDER BY id")
	if err != nil {
		return nil, fmt.Errorf("read the private namespaces: %w", err)
	}
	defer rows.Close()
	var out []Namespace
	for rows.Next() {
		n, err := scanNamespace(rows)
		if err != nil {
			return nil, fmt.Errorf("read the private namespaces: %w", err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the private namespaces: %w", err)
	}
	return out, nil
}

func scanNamespace(row interface{ Scan(...any) error }) (Namespace, error) {
	var n Namespace
	var at int64
	if err := row.Scan(&n.ID, &n.Type, &n.Namespace, &n.CreatedBy, &at); err != nil {
		return Namespace{}, err
	}
	n.CreatedAt = fromMicros(at)
	return n, nil
}

// Settings returns every stored setting in the transaction of a, ordered by key.
func (a *Agreed) Settings(ctx context.Context) ([]Setting, error) { return readSettings(ctx, a.tx) }
