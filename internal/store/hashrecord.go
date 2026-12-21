// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrHashMismatch means a stored hash record has another hash, size, or type hash: the reason code hash-mismatch.
// PutHashRecord leaves the stored record as it was.
var ErrHashMismatch = errors.New("the hash differs from the hash record")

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

// HashKey names one file of one version. Package is the name as the adapter of the package type writes it; the store
// compares it byte for byte. A key without Mirror is the same on every public mirror and upstream of the package
// type. A key with Mirror belongs to that mirror alone: the records of a mirror whose upstream needs credentials are
// private to it (docs/concepts/09-storage-and-cache.md, Hash records and their scope).
type HashKey struct {
	// Mirror is the mirror of a private record, or "" for the type-wide record of public mirrors.
	Mirror string
	// Type is the package type, as the config file names it: go, pypi, npm, oci, cargo, maven, nuget, rpm, apt, apk,
	// or pacman.
	Type    string
	Package string
	Version string
	File    string
}

// String names the file for errors and logs. The names come from an upstream, so they are quoted.
func (k HashKey) String() string {
	s := fmt.Sprintf("%s package %q version %q file %q", k.Type, k.Package, k.Version, k.File)
	if k.Mirror != "" {
		s += fmt.Sprintf(" of mirror %q", k.Mirror)
	}
	return s
}

// table is the table of the record of k, and the condition and the arguments that select it.
func (k HashKey) table() (table, where string, args []any) {
	args = []any{k.Type, k.Package, k.Version, k.File}
	if k.Mirror == "" {
		return "hash_records", "type = ? AND package = ? AND version = ? AND file = ?", args
	}
	return "mirror_hash_records", "mirror = ? AND type = ? AND package = ? AND version = ? AND file = ?",
		append([]any{k.Mirror}, args...)
}

// HashRecord is the hash of a file the first time mirror saw it. It never changes.
type HashRecord struct {
	HashKey
	SHA256 [32]byte
	Size   int64
	// TypeHashAlg and TypeHash are the hash in the form of the package type, where it has one: for a Go module the
	// algorithm h1 and the value after "h1:" in a go.sum line (decision 0042). Both are empty for a type without one.
	TypeHashAlg string
	TypeHash    string
	// FirstSeen is the time mirror wrote the record. It comes from the command, not from the clock of a node.
	FirstSeen time.Time
	Source    HashSource
}

func (r HashRecord) check() error {
	switch {
	case r.Type == "" || r.Package == "" || r.Version == "" || r.File == "":
		return errors.New("a hash record needs a package type, a package, a version, and a file")
	case r.Size < 0:
		return fmt.Errorf("hash record of %s has size %d; a size is 0 or more", r.HashKey, r.Size)
	case (r.TypeHashAlg == "") != (r.TypeHash == ""):
		return fmt.Errorf("hash record of %s: a type hash needs both its algorithm and its value", r.HashKey)
	case r.FirstSeen.IsZero():
		return fmt.Errorf("hash record of %s: the time it was first seen is missing", r.HashKey)
	case r.Source != FromUpstream && r.Source != FromFirstDownload:
		return fmt.Errorf("hash record of %s has source %q; want %q or %q", r.HashKey, r.Source, FromUpstream,
			FromFirstDownload)
	}
	return checkTime("the first-seen time", r.FirstSeen)
}

// PutHashRecord stores r if no record for its key exists. A record that equals the stored one in hash, size, and
// type hash is no change, and PutHashRecord returns nil. Otherwise it returns a *HashRecordConflict with the stored
// record, which wraps ErrHashMismatch, and changes nothing. FirstSeen and Source of a later put do not count: the
// first sight decided them.
func (a *Agreed) PutHashRecord(ctx context.Context, r HashRecord) error {
	if err := r.check(); err != nil {
		return err
	}
	stored, err := hashRecord(ctx, a.tx, r.HashKey)
	switch {
	case errors.Is(err, ErrNotFound):
		table, _, key := r.HashKey.table()
		cols := "type, package, version, file"
		if r.Mirror != "" {
			cols = "mirror, " + cols
		}
		_, err = a.tx.ExecContext(ctx, "INSERT INTO "+table+" ("+cols+
			", sha256, size, type_hash_alg, type_hash, first_seen_at, source) VALUES ("+
			strings.Repeat("?, ", len(key))+"?, ?, ?, ?, ?, ?)",
			append(key, hex.EncodeToString(r.SHA256[:]), r.Size, nullString(r.TypeHashAlg), nullString(r.TypeHash),
				micros(r.FirstSeen), string(r.Source))...)
		if err != nil {
			return fmt.Errorf("store the hash record of %s: %w", r.HashKey, err)
		}
		return nil
	case err != nil:
		return err
	case stored.SHA256 != r.SHA256 || stored.Size != r.Size || stored.TypeHashAlg != r.TypeHashAlg ||
		stored.TypeHash != r.TypeHash:
		return &HashRecordConflict{Stored: stored}
	}
	return nil
}

// HashRecordConflict is the error of PutHashRecord for a record that differs from the stored one.
type HashRecordConflict struct {
	// Stored is the record in the database, which stays as it is.
	Stored HashRecord
}

func (e *HashRecordConflict) Error() string {
	return fmt.Sprintf("hash record of %s: %v; a hash record is never replaced", e.Stored.HashKey, ErrHashMismatch)
}

// Unwrap returns ErrHashMismatch.
func (e *HashRecordConflict) Unwrap() error { return ErrHashMismatch }

// HashRecord returns the record of key, or an error that wraps ErrNotFound.
func (s *Store) HashRecord(ctx context.Context, key HashKey) (HashRecord, error) {
	return hashRecord(ctx, s.db, key)
}

// querier is what the pool and *sql.Tx have in common for a read.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func hashRecord(ctx context.Context, q querier, key HashKey) (HashRecord, error) {
	r := HashRecord{HashKey: key}
	var sum, source string
	var alg, typeHash sql.NullString
	var firstSeen int64
	table, where, args := key.table()
	err := q.QueryRowContext(ctx, "SELECT sha256, size, type_hash_alg, type_hash, first_seen_at, source FROM "+
		table+" WHERE "+where, args...).Scan(&sum, &r.Size, &alg, &typeHash, &firstSeen, &source)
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
	r.TypeHashAlg, r.TypeHash = alg.String, typeHash.String
	r.FirstSeen = fromMicros(firstSeen)
	r.Source = HashSource(source)
	return r, nil
}

// nullString stores the empty string as NULL.
func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}
