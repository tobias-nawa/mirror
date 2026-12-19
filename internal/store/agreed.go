// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// The tables of migration 1 get their API with the code that uses them:
// TODO(#27): sessions and session_last_seen, with the login over HTTP.
// TODO(#28): the audit log, with its own migration; an agreed change and its audit log entry are then written in
// the same transaction of WriteAgreed (docs/concepts/06-architecture.md).
// TODO(#30): blobs, blob_uses, and pins, with the package request; deny_entries, allow_entries, exemptions, and
// malware_releases, with the admin API.
// TODO(#32): quarantine_marks and quarantine_files, with the malware feed.

// ErrNotFound means the database has no row for the key.
var ErrNotFound = errors.New("not found")

// Agreed writes agreed state: the tables that change only through the apply function, the same way on every node
// (docs/concepts/06-architecture.md). It exists only inside WriteAgreed, so every write of agreed state is one
// transaction. Its methods use no clock: every time and every actor comes from the caller. The one random number is
// the nonce of a sealed field, which is node state (see newFieldSealer).
type Agreed struct {
	tx   *sql.Tx
	seal cipher.AEAD
}

// WriteAgreed runs fn in one transaction and commits it when fn returns nil. When fn returns an error, nothing fn
// wrote stays, and WriteAgreed returns that error.
func (s *Store) WriteAgreed(ctx context.Context, fn func(*Agreed) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin a change of agreed state: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(&Agreed{tx: tx, seal: s.seal}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit a change of agreed state: %w", err)
	}
	return nil
}

// micros is how the schema stores a time: microseconds since 1970-01-01 UTC. Digits below a microsecond are dropped.
// Callers check the time with checkTime first.
func micros(t time.Time) int64 { return t.UnixMicro() }

// checkTime refuses a time outside the years 1 to 9999. UnixMicro is undefined outside about 290,000 years from 1970
// (https://pkg.go.dev/time#Time.UnixMicro), and an upstream can state any number; RFC 3339 has four-digit years.
func checkTime(what string, t time.Time) error {
	if y := t.UTC().Year(); y < 1 || y > 9999 {
		return fmt.Errorf("%s is in the year %d; a time must be in the years 1 to 9999", what, y)
	}
	return nil
}

func fromMicros(v int64) time.Time { return time.UnixMicro(v).UTC() }
