// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package audit is the audit log of mirror: the kinds of entries, the one function that appends, and the reads of
// the admin web UI and the admin API (docs/screens/audit-log.md). The log is a table in the database
// (decision 0027). Nothing here changes or deletes an entry, and no entry holds a secret.
//
// Each entry carries the id of the node that wrote it, a sequence number of that node, and the hash of the entry
// before it of the same node (docs/concepts/06-architecture.md). Verify walks that chain. Whoever holds the key and
// the database file can rewrite a whole chain, so an export kept elsewhere is what shows such a change.
package audit

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// Log reads and appends the audit log of one node.
type Log struct {
	st   *store.Store
	node string
	// entries reads a page of the store; a test replaces it to make one read fail.
	entries func(context.Context, store.AuditFilter, store.AuditPage) ([]store.AuditEntry, error)
}

// New returns the audit log of node in st. The node id is 1 to 64 lower-case letters, digits, and hyphens. New
// refuses a database whose list of kinds differs from Kinds, so no entry of a known kind can fail later for that
// reason.
func New(ctx context.Context, st *store.Store, node string) (*Log, error) {
	if err := checkNode(node); err != nil {
		return nil, err
	}
	stored, err := st.AuditKinds(ctx)
	if err != nil {
		return nil, err
	}
	want := make([]string, 0, len(kinds))
	for _, k := range kinds {
		want = append(want, string(k))
	}
	if !slices.Equal(stored, want) {
		return nil, errors.New("the database knows other kinds of audit log entries than this mirror; " +
			"start the mirror that wrote the database")
	}
	return &Log{st: st, node: node, entries: st.AuditEntries}, nil
}

func checkNode(node string) error {
	if node == "" || len(node) > maxNode {
		return fmt.Errorf("a node id has 1 to %d characters, not %d", maxNode, len(node))
	}
	for _, r := range node {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return fmt.Errorf("node id %q: use lower-case letters, digits, and hyphens", node)
		}
	}
	return nil
}

// Append writes e as the next entry of the node, in the transaction of w, and returns the entry. Through
// store.WriteAgreed, w is Agreed.AuditLog, so a change of agreed state and its entry commit together; for an entry
// of its own, such as a served file, w comes from store.WriteAudit. An error leaves the transaction to be rolled
// back by the caller, and a served file is then refused with audit-unavailable.
func (l *Log) Append(ctx context.Context, w *store.AuditWriter, e Event) (Entry, error) {
	if err := e.check(); err != nil {
		return Entry{}, fmt.Errorf("write the audit log: %w", err)
	}
	d, err := e.encodeDetails()
	if err != nil {
		return Entry{}, fmt.Errorf("write the audit log: event %s: %w", e.Kind, err)
	}
	var addr string
	if e.Address.IsValid() {
		addr = e.Address.Unmap().String()
	}
	row, err := w.Append(ctx, store.AuditEntry{
		Node: l.node, Time: e.Time, Kind: string(e.Kind), Actor: e.Actor.text, Port: string(e.Port),
		Address: addr, Mirror: e.Mirror, Package: e.Package, Version: e.Version, File: e.File, Code: e.Code,
		WouldBlock: e.WouldBlock, Reason: e.Reason, Details: d,
	})
	if err != nil {
		return Entry{}, err
	}
	return fromStore(row), nil
}

// Entry is one stored entry. Its JSON form is one line of the export: every field, always present, with the hashes
// in hex.
type Entry struct {
	ID         int64     `json:"id"`
	Node       string    `json:"node"`
	Seq        int64     `json:"seq"`
	Time       time.Time `json:"time"`
	Kind       Kind      `json:"kind"`
	Actor      string    `json:"actor"`
	Port       Port      `json:"port"`
	Address    string    `json:"address"`
	Mirror     string    `json:"mirror"`
	Package    string    `json:"package"`
	Version    string    `json:"version"`
	File       string    `json:"file"`
	Code       string    `json:"code"`
	WouldBlock string    `json:"would_block"`
	Reason     string    `json:"reason"`
	// Details is the JSON object of the changes and notes, as stored.
	Details []byte `json:"-"`
	// Prev is the hash of the entry before it of the same node; Hash is the hash of this entry.
	Prev [32]byte `json:"-"`
	Hash [32]byte `json:"-"`
}

func fromStore(r store.AuditEntry) Entry {
	return Entry{
		ID: r.ID, Node: r.Node, Seq: r.Seq, Time: r.Time, Kind: Kind(r.Kind), Actor: r.Actor, Port: Port(r.Port),
		Address: r.Address, Mirror: r.Mirror, Package: r.Package, Version: r.Version, File: r.File, Code: r.Code,
		WouldBlock: r.WouldBlock, Reason: r.Reason, Details: r.Details, Prev: r.Prev, Hash: r.Sum,
	}
}

// MarshalJSON returns the line of the export: "record":"entry", the fields of Entry, details as a JSON object,
// prev_sha256, and sha256.
func (e Entry) MarshalJSON() ([]byte, error) {
	// plain has the fields of Entry without this method.
	type plain Entry
	return json.Marshal(struct {
		Record string `json:"record"`
		plain
		Details json.RawMessage `json:"details"`
		Prev    string          `json:"prev_sha256"`
		Hash    string          `json:"sha256"`
	}{"entry", plain(e), e.Details, hex.EncodeToString(e.Prev[:]), hex.EncodeToString(e.Hash[:])})
}
