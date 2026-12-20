// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"time"
)

// AuditEntry is one entry of the audit log (decision 0027). The audit package builds and checks it; the store adds
// its place in the chain and keeps it as it was written. The store has no function that changes or deletes an entry.
type AuditEntry struct {
	// ID orders the entries of this database. Node and Seq name the entry on every node: Seq counts the entries of
	// Node from 1 without a gap (docs/concepts/06-architecture.md).
	ID   int64
	Node string
	Seq  int64
	// Time is stored in microseconds; digits below a microsecond are dropped.
	Time time.Time
	Kind string
	// Actor is user:<id>, token:<id>, local:<operating system user>, address:<client address>, or system.
	Actor string
	// Port is repository, user, admin, local, or empty for a job of mirror.
	Port    string
	Address string
	Mirror  string
	Package string
	Version string
	File    string
	// Code is the reason code; WouldBlock is the code of the block that dry run did not apply.
	Code       string
	WouldBlock string
	// Reason is the text a person wrote for a change.
	Reason string
	// Details is a JSON object of at most 16 KiB. The hash covers its bytes as stored.
	Details []byte
	// Prev is the hash of the entry before it of the same node, or 32 zero bytes for the first entry of a node. Sum
	// is the hash of this entry, which covers Prev.
	Prev, Sum [32]byte
}

// AuditWriter appends entries to the audit log inside one transaction: the one of WriteAgreed through
// Agreed.AuditLog, or the one of WriteAudit. Its methods use no clock.
type AuditWriter struct {
	tx *sql.Tx
}

// WriteAudit runs fn in one transaction and commits it when fn returns nil: for an entry that records no change of
// agreed state, such as a served file. When fn returns an error, nothing fn wrote stays. As in WriteAgreed, fn must
// not call another write method of s.
func (s *Store) WriteAudit(ctx context.Context, fn func(*AuditWriter) error) error {
	return s.inTx(ctx, "an audit log entry", func(tx *sql.Tx) error { return fn(&AuditWriter{tx: tx}) })
}

// Append writes e as the next entry of its node and returns it with its id, sequence number, and hashes. It ignores
// the ID, Seq, Prev, and Sum that e has. The transaction holds the write lock from its start (see dsn), so no other
// entry comes between the read of the last entry and the insert.
func (w *AuditWriter) Append(ctx context.Context, e AuditEntry) (AuditEntry, error) {
	if e.Node == "" || e.Time.IsZero() || len(e.Details) == 0 {
		return AuditEntry{}, errors.New("an audit log entry needs a node, a time, and details")
	}
	if err := checkTime("the time of the audit log entry", e.Time); err != nil {
		return AuditEntry{}, err
	}
	e.Time = fromMicros(micros(e.Time))
	err := w.tx.QueryRowContext(ctx, "SELECT ifnull(max(id), 0) + 1 FROM audit_log").Scan(&e.ID)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("read the last audit log entry: %w", err)
	}
	var prev []byte
	err = w.tx.QueryRowContext(ctx, "SELECT seq, sha256 FROM audit_log WHERE node = ? ORDER BY seq DESC LIMIT 1",
		e.Node).Scan(&e.Seq, &prev)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		e.Seq, e.Prev = 0, [32]byte{}
	case err != nil:
		return AuditEntry{}, fmt.Errorf("read the last audit log entry of node %s: %w", e.Node, err)
	case len(prev) != len(e.Prev):
		// The schema allows only 32 bytes, so this is a damaged database.
		return AuditEntry{}, fmt.Errorf("the last audit log entry of node %s has a hash of %d bytes", e.Node,
			len(prev))
	default:
		copy(e.Prev[:], prev)
	}
	e.Seq++
	e.Sum = auditSum(e)
	_, err = w.tx.ExecContext(ctx, `INSERT INTO audit_log (id, node, seq, at, kind, actor, port, address, mirror,
		package, version, file, code, would_block, reason, details, prev_sha256, sha256)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.Node, e.Seq, micros(e.Time), e.Kind, e.Actor, e.Port, e.Address, e.Mirror, e.Package, e.Version,
		e.File, e.Code, e.WouldBlock, e.Reason, string(e.Details), e.Prev[:], e.Sum[:])
	if err != nil {
		return AuditEntry{}, fmt.Errorf("write the audit log entry of kind %q: %w", e.Kind, err)
	}
	return e, nil
}

// auditHashName starts the encoding of an entry, so that an encoding of another version or of another record never
// gives the same bytes.
const auditHashName = "mirror audit log entry 1"

// auditSum is the SHA-256 of e in a fixed encoding: every field in a fixed order, each as its length in 8 bytes,
// big endian, and then its bytes; numbers as 8 bytes, big endian. No field can run into the next, and the hash does
// not depend on a JSON encoder. ID is not part of it: it orders the entries of one database only.
func auditSum(e AuditEntry) [32]byte {
	h := sha256.New()
	field(h, []byte(auditHashName))
	field(h, []byte(e.Node))
	number(h, e.Seq)
	number(h, micros(e.Time))
	for _, s := range []string{e.Kind, e.Actor, e.Port, e.Address, e.Mirror, e.Package, e.Version, e.File, e.Code,
		e.WouldBlock, e.Reason} {
		field(h, []byte(s))
	}
	field(h, e.Details)
	field(h, e.Prev[:])
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func field(h hash.Hash, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	h.Write(n[:])
	h.Write(b)
}

func number(h hash.Hash, v int64) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(v))
	field(h, n[:])
}

// AuditKinds returns the kinds of audit log entries that the database accepts, in order.
func (s *Store) AuditKinds(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT kind FROM audit_kinds ORDER BY kind")
	if err != nil {
		return nil, fmt.Errorf("read the kinds of audit log entries: %w", err)
	}
	defer rows.Close()
	var kinds []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, fmt.Errorf("read the kinds of audit log entries: %w", err)
		}
		kinds = append(kinds, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the kinds of audit log entries: %w", err)
	}
	return kinds, nil
}
