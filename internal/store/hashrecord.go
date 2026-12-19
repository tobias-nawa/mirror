// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// The reasons PutHashRecord refuses a record. Both leave the stored record as it was.
var (
	// ErrHashMismatch means the stored record has another hash or size: the reason code hash-mismatch.
	ErrHashMismatch = errors.New("the hash differs from the hash record")
	// ErrPublishTimeChanged means the stored record has another first publish time, or has one where the new record
	// has none or the other way round: the alert publish-time-changed (decision 0043).
	ErrPublishTimeChanged = errors.New("the publish time differs from the hash record")
)

// HashSource says where the hash of a record came from.
type HashSource string

// The sources of a hash.
const (
	// FromUpstream is a hash from the upstream metadata.
	FromUpstream HashSource = "upstream"
	// FromFirstDownload is the hash of the first download of a file for which the upstream has no hash, such as a
	// private Go module (decision 0042).
	FromFirstDownload HashSource = "first-download"
)

// HashKey names one file of one version, the same on every mirror. Package is the name as the adapter of the
// package type writes it; the store compares it byte for byte.
type HashKey struct {
	// Type is the package type, as the config file names it: go, pypi, npm, oci, cargo, maven, nuget, rpm, apt, apk,
	// or pacman.
	Type    string
	Package string
	Version string
	File    string
}

// HashRecord is the hash of a file the first time mirror saw it. It never changes.
type HashRecord struct {
	HashKey
	SHA256 [32]byte
	Size   int64
	// Published is the first publish time mirror saw for the version, or for the file where the package type gives
	// one per file. The zero time means the upstream stated none.
	Published time.Time
	// FirstSeen is the time mirror wrote the record. It comes from the command, not from the clock of a node.
	FirstSeen time.Time
	Source    HashSource
}

func (r HashRecord) check() error {
	switch {
	case r.Type == "" || r.Package == "" || r.Version == "" || r.File == "":
		return errors.New("a hash record needs a package type, a package, a version, and a file")
	case r.Size < 0:
		return fmt.Errorf("a hash record has size %d; a size is 0 or more", r.Size)
	case r.FirstSeen.IsZero():
		return errors.New("a hash record needs the time it was first seen")
	case r.Source != FromUpstream && r.Source != FromFirstDownload:
		return fmt.Errorf("a hash record has source %q; want %q or %q", r.Source, FromUpstream, FromFirstDownload)
	}
	return errors.Join(checkTime("the publish time", r.Published), checkTime("the first-seen time", r.FirstSeen))
}

// PutHashRecord stores r if no record for its key exists. A record that equals the stored one in hash, size, and
// publish time is no change, and PutHashRecord returns nil. Otherwise it returns an error that wraps
// ErrHashMismatch or ErrPublishTimeChanged, a *HashRecordConflict with the stored record, and changes nothing.
// FirstSeen and Source of a later put do not count: the first sight decided them.
func (a *Agreed) PutHashRecord(ctx context.Context, r HashRecord) error {
	if err := r.check(); err != nil {
		return err
	}
	stored, err := hashRecord(ctx, a.tx, r.HashKey)
	switch {
	case errors.Is(err, ErrNotFound):
		_, err = a.tx.ExecContext(ctx, `INSERT INTO hash_records
			(type, package, version, file, sha256, size, published_at, first_seen_at, source)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.Type, r.Package, r.Version, r.File, hex.EncodeToString(r.SHA256[:]), r.Size,
			nullMicros(r.Published), micros(r.FirstSeen), string(r.Source))
		if err != nil {
			return fmt.Errorf("store the hash record of %s: %w", r.HashKey, err)
		}
		return nil
	case err != nil:
		return err
	case stored.SHA256 != r.SHA256 || stored.Size != r.Size:
		return &HashRecordConflict{Stored: stored, Err: ErrHashMismatch}
	case !samePublishTime(stored.Published, r.Published):
		return &HashRecordConflict{Stored: stored, Err: ErrPublishTimeChanged}
	}
	return nil
}

// samePublishTime compares two publish times in the precision that is stored.
func samePublishTime(stored, put time.Time) bool {
	if stored.IsZero() || put.IsZero() {
		return stored.IsZero() && put.IsZero()
	}
	return micros(stored) == micros(put)
}

// HashRecordConflict is the error of PutHashRecord for a record that differs from the stored one.
type HashRecordConflict struct {
	// Stored is the record in the database, which stays as it is.
	Stored HashRecord
	// Err is ErrHashMismatch or ErrPublishTimeChanged.
	Err error
}

func (e *HashRecordConflict) Error() string {
	return fmt.Sprintf("hash record of %s: %v; a hash record is never replaced", e.Stored.HashKey, e.Err)
}

func (e *HashRecordConflict) Unwrap() error { return e.Err }

// String names the file for errors and logs. The names come from an upstream, so they are quoted.
func (k HashKey) String() string {
	return fmt.Sprintf("%s package %q version %q file %q", k.Type, k.Package, k.Version, k.File)
}

// HashRecord returns the record of key, or an error that wraps ErrNotFound.
func (s *Store) HashRecord(ctx context.Context, key HashKey) (HashRecord, error) {
	return hashRecord(ctx, s.db, key)
}

// querier is what *sql.DB and *sql.Tx have in common for a read.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func hashRecord(ctx context.Context, q querier, key HashKey) (HashRecord, error) {
	r := HashRecord{HashKey: key}
	var sum, source string
	var published sql.NullInt64
	var firstSeen int64
	err := q.QueryRowContext(ctx, `SELECT sha256, size, published_at, first_seen_at, source FROM hash_records
		WHERE type = ? AND package = ? AND version = ? AND file = ?`,
		key.Type, key.Package, key.Version, key.File).Scan(&sum, &r.Size, &published, &firstSeen, &source)
	if errors.Is(err, sql.ErrNoRows) {
		return HashRecord{}, fmt.Errorf("hash record of %s: %w", key, ErrNotFound)
	}
	if err != nil {
		return HashRecord{}, fmt.Errorf("read the hash record of %s: %w", key, err)
	}
	// The schema allows only 64 lower-case hex digits, so this decodes into exactly 32 bytes.
	if _, err := hex.Decode(r.SHA256[:], []byte(sum)); err != nil {
		return HashRecord{}, fmt.Errorf("read the hash record of %s: %w", key, err)
	}
	r.Published = fromNullMicros(published)
	r.FirstSeen = fromMicros(firstSeen)
	r.Source = HashSource(source)
	return r, nil
}
