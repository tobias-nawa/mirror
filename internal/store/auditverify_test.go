// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestVerifyAuditFindsTampering plays an attacker who holds the key and the database file: SQL can drop the
// triggers and change or delete entries. VerifyAudit names the first entry that no longer fits.
func TestVerifyAuditFindsTampering(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		// tamper runs after five entries; entries[i] has id and seq i+1.
		tamper  func(t *testing.T, s *Store, entries []AuditEntry)
		from    int
		breakAt int64
		problem string
	}{
		{"none", func(*testing.T, *Store, []AuditEntry) {}, -1, 0, ""},
		{"changed field", func(t *testing.T, s *Store, _ []AuditEntry) {
			exec(t, s, "DROP TRIGGER audit_log_never_changed", "UPDATE audit_log SET version = '8.4.3' WHERE id = 3")
		}, -1, 3, "was changed"},
		{"changed details", func(t *testing.T, s *Store, _ []AuditEntry) {
			exec(t, s, "DROP TRIGGER audit_log_never_changed", `UPDATE audit_log SET details = '{"a":1}' WHERE id = 2`)
		}, -1, 2, "was changed"},
		{"changed time", func(t *testing.T, s *Store, _ []AuditEntry) {
			exec(t, s, "DROP TRIGGER audit_log_never_changed", "UPDATE audit_log SET at = at + 1 WHERE id = 5")
		}, -1, 5, "was changed"},
		{"changed field with a new hash", func(t *testing.T, s *Store, entries []AuditEntry) {
			e := entries[2]
			e.Version = "8.4.3"
			sum := auditSum(e)
			exec(t, s, "DROP TRIGGER audit_log_never_changed", "UPDATE audit_log SET version = '8.4.3', sha256 = x'"+
				hex.EncodeToString(sum[:])+"' WHERE id = 3")
		}, -1, 3, "hash that the next entry names"},
		{"changed link", func(t *testing.T, s *Store, _ []AuditEntry) {
			exec(t, s, "DROP TRIGGER audit_log_never_changed", "UPDATE audit_log SET prev_sha256 = zeroblob(32) "+
				"WHERE id = 4")
		}, -1, 4, "entry before does not match"},
		{"deleted entry", func(t *testing.T, s *Store, _ []AuditEntry) {
			exec(t, s, "DROP TRIGGER audit_log_never_deleted", "DELETE FROM audit_log WHERE id = 3")
		}, -1, 4, "sequence 4 follows 2"},
		{"deleted first entries", func(t *testing.T, s *Store, _ []AuditEntry) {
			exec(t, s, "DROP TRIGGER audit_log_never_deleted", "DELETE FROM audit_log WHERE id <= 2")
		}, -1, 3, "before sequence 3 are missing"},
		{"changed entry before the range", func(t *testing.T, s *Store, _ []AuditEntry) {
			exec(t, s, "DROP TRIGGER audit_log_never_changed", "UPDATE audit_log SET sha256 = zeroblob(32) WHERE id = 2")
		}, 2, 2, "hash that the next entry names"},
		{"changed entry outside the range", func(t *testing.T, s *Store, _ []AuditEntry) {
			exec(t, s, "DROP TRIGGER audit_log_never_changed", "UPDATE audit_log SET version = 'x' WHERE id = 1")
		}, 2, 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newStore(t)
			entries := appendAudit(t, s, 5)
			c.tamper(t, s, entries)
			var f AuditFilter
			if c.from >= 0 {
				f.From = entries[c.from].Time
			}
			got, err := s.VerifyAudit(context.Background(), f, nil)
			if err != nil {
				t.Fatal(err)
			}
			if c.breakAt == 0 {
				if got.Break != nil {
					t.Fatalf("break %+v in a whole chain", got.Break)
				}
				return
			}
			if got.Break == nil || got.Break.ID != c.breakAt || got.Break.Node != "node-1" ||
				!strings.Contains(got.Break.Problem, c.problem) {
				t.Fatalf("break %+v, want entry %d with %q", got.Break, c.breakAt, c.problem)
			}
		})
	}
}

func TestVerifyAuditRange(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	entries := appendAudit(t, s, 5)
	ctx := context.Background()
	got, err := s.VerifyAudit(ctx, AuditFilter{From: entries[1].Time, To: entries[3].Time}, nil)
	if err != nil || got.Break != nil || got.Checked != 2 || !got.First.Equal(entries[1].Time) ||
		!got.Last.Equal(entries[2].Time) {
		t.Errorf("VerifyAudit of entries 2 and 3: %+v, %v", got, err)
	}
	got, err = s.VerifyAudit(ctx, AuditFilter{From: auditStart.Add(time.Hour)}, nil)
	if err != nil || got.Checked != 0 || got.Break != nil {
		t.Errorf("VerifyAudit of an empty range: %+v, %v", got, err)
	}
	backwards := AuditFilter{From: auditStart, To: auditStart.Add(-time.Second)}
	if _, err := s.VerifyAudit(ctx, backwards, nil); err == nil {
		t.Error("VerifyAudit of a range that ends before it starts passed")
	}
	if _, err := s.VerifyAudit(ctx, AuditFilter{}, []AuditHead{{Node: "node-1"}}); err == nil {
		t.Error("VerifyAudit with a head without a sequence number passed")
	}
}

// TestVerifyAuditInPages checks a chain longer than one page.
func TestVerifyAuditInPages(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	err := s.WriteAudit(ctx, func(w *AuditWriter) error {
		for i := range MaxAuditPage + 5 {
			if _, err := w.Append(ctx, sampleAudit(i)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.VerifyAudit(ctx, AuditFilter{}, nil)
	if err != nil || got.Break != nil || got.Checked != MaxAuditPage+5 {
		t.Errorf("VerifyAudit: %+v, %v", got, err)
	}
}

func TestAuditHeads(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	entries := appendAudit(t, s, 5)
	heads, err := s.AuditHeads(ctx, 0)
	want := []AuditHead{{Node: "node-1", Seq: 5, Sum: entries[4].Sum}}
	if err != nil || !reflect.DeepEqual(heads, want) {
		t.Fatalf("AuditHeads = %+v, %v; want %+v", heads, err, want)
	}
	heads, err = s.AuditHeads(ctx, 2)
	want = []AuditHead{{Node: "node-1", Seq: 2, Sum: entries[1].Sum}}
	if err != nil || !reflect.DeepEqual(heads, want) {
		t.Errorf("AuditHeads up to id 2 = %+v, %v", heads, err)
	}
	if c, err := s.VerifyAudit(ctx, AuditFilter{}, heads); err != nil || c.Break != nil {
		t.Fatalf("VerifyAudit of a whole chain with its head: %+v, %v", c, err)
	}
}

// TestVerifyAuditFindsTruncation removes the newest entries and puts the trigger back, as someone with the key and
// the file can. The chain that is left is whole; the heads of an earlier export show the cut.
func TestVerifyAuditFindsTruncation(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	entries := appendAudit(t, s, 5)
	heads := []AuditHead{{Node: "node-1", Seq: 5, Sum: entries[4].Sum}}
	exec(t, s, "DROP TRIGGER audit_log_never_deleted", "DELETE FROM audit_log WHERE id >= 4",
		"CREATE TRIGGER audit_log_never_deleted BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'x'); END")
	if c, err := s.VerifyAudit(ctx, AuditFilter{}, nil); err != nil || c.Break != nil {
		t.Fatalf("without a head the cut is not seen: %+v, %v", c, err)
	}
	c, err := s.VerifyAudit(ctx, AuditFilter{}, heads)
	if err != nil || c.Break == nil {
		t.Fatalf("VerifyAudit after the cut: %+v, %v", c, err)
	}
	want := AuditBreak{Node: "node-1", Seq: 5, Time: entries[2].Time,
		Problem: "the chain ends before sequence 5, the head of the export: entries were removed"}
	if *c.Break != want {
		t.Errorf("break %+v, want %+v", *c.Break, want)
	}
}

func TestVerifyAuditOtherHead(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	entries := appendAudit(t, s, 3)
	// A rewritten head: the same sequence number with another hash.
	other := []AuditHead{{Node: "node-1", Seq: 3, Sum: entries[0].Sum}}
	c, err := s.VerifyAudit(ctx, AuditFilter{}, other)
	if err != nil || c.Break == nil || c.Break.ID != 3 || !strings.Contains(c.Break.Problem, "differs from the head") {
		t.Fatalf("VerifyAudit with another head: %+v, %v", c.Break, err)
	}
	// A node that has no entry left.
	gone := []AuditHead{{Node: "node-9", Seq: 1}}
	if c, err = s.VerifyAudit(ctx, AuditFilter{}, gone); err != nil || c.Break == nil || !c.Break.Time.IsZero() {
		t.Fatalf("VerifyAudit with the head of a node without entries: %+v, %v", c.Break, err)
	}
}

// TestVerifyAuditEarliestBreak changes an entry of two nodes: the break with the earlier time is reported, whatever
// the order of the nodes.
func TestVerifyAuditEarliestBreak(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	err := s.WriteAudit(ctx, func(w *AuditWriter) error {
		for i := range 6 {
			e := sampleAudit(i)
			// node-a has the later entries.
			e.Node = []string{"node-b", "node-a"}[i%2]
			if _, err := w.Append(ctx, e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	exec(t, s, "DROP TRIGGER audit_log_never_changed", "UPDATE audit_log SET reason = 'x' WHERE id IN (3, 4)")
	c, err := s.VerifyAudit(ctx, AuditFilter{}, nil)
	if err != nil || c.Break == nil || c.Break.ID != 3 || c.Break.Node != "node-b" {
		t.Fatalf("break %+v, %v; want entry 3 of node-b", c.Break, err)
	}
	if c.Checked != 2 {
		t.Errorf("checked %d entries, want the one before each break", c.Checked)
	}
}
