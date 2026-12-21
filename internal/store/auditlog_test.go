// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var auditStart = time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)

func sampleAudit(i int) AuditEntry {
	return AuditEntry{
		Node:    "node-1",
		Time:    auditStart.Add(time.Duration(i) * time.Minute),
		Kind:    "package.serve",
		Actor:   "token:ci1",
		Port:    "repository",
		Address: "203.0.113.20",
		Mirror:  "npm-main",
		Package: "vite",
		Version: "8.4.4",
		File:    "vite-8.4.4.tgz",
		Code:    "ok",
		Details: []byte("{}"),
	}
}

// appendAudit writes n sample entries, each in its own transaction, and returns them.
func appendAudit(t *testing.T, s *Store, n int) []AuditEntry {
	t.Helper()
	var out []AuditEntry
	for i := range n {
		err := s.WriteAudit(context.Background(), func(w *AuditWriter) error {
			e, err := w.Append(context.Background(), sampleAudit(i))
			out = append(out, e)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestAuditAppendLinksTheChain(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	got := appendAudit(t, s, 3)
	for i, e := range got {
		if e.ID != int64(i+1) || e.Seq != int64(i+1) {
			t.Errorf("entry %d: id %d, seq %d", i, e.ID, e.Seq)
		}
		if e.Sum != auditSum(e) {
			t.Errorf("entry %d: the stored hash is not the hash of the entry", i)
		}
	}
	if got[0].Prev != ([32]byte{}) || got[1].Prev != got[0].Sum || got[2].Prev != got[1].Sum {
		t.Error("an entry does not name the hash of the entry before it")
	}
}

func TestAuditChainPerNode(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	appendAudit(t, s, 3)
	var second AuditEntry
	err := s.WriteAudit(context.Background(), func(w *AuditWriter) error {
		e := sampleAudit(9)
		e.Node = "node-2"
		var err error
		second, err = w.Append(context.Background(), e)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != 4 || second.Seq != 1 || second.Prev != ([32]byte{}) {
		t.Errorf("first entry of node-2: id %d, seq %d, prev %x", second.ID, second.Seq, second.Prev)
	}
	c, err := s.VerifyAudit(context.Background(), AuditFilter{}, nil)
	if err != nil || c.Break != nil || c.Checked != 4 {
		t.Errorf("VerifyAudit: %+v, %v", c, err)
	}
	if !c.First.Equal(auditStart) || !c.Last.Equal(auditStart.Add(9*time.Minute)) {
		t.Errorf("checked range %v to %v", c.First, c.Last)
	}
}

// TestAuditSumEncoding pins the encoding of the hash: an export checked by another program depends on it.
func TestAuditSumEncoding(t *testing.T) {
	t.Parallel()
	e := sampleAudit(0)
	e.Seq = 1
	sum := auditSum(e)
	const want = "bcad3f4f26ca33169afbca09bdf3cc9dd6e10fbc9e469535c1e97ebd6c4428fa"
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Errorf("hash %s, want %s; an encoding that changes on purpose needs a new auditHashName", got, want)
	}
	// Two fields that run into each other give another hash.
	a, b := e, e
	a.Mirror, a.Package = "npm-mainvite", ""
	b.Mirror, b.Package = "npm-main", "vite"
	if auditSum(a) == auditSum(b) {
		t.Error("the encoding does not separate the fields")
	}
	for name, change := range map[string]func(*AuditEntry){
		"details": func(e *AuditEntry) { e.Details = []byte(`{ }`) },
		"time":    func(e *AuditEntry) { e.Time = e.Time.Add(time.Microsecond) },
		"prev":    func(e *AuditEntry) { e.Prev[31] = 1 },
		"node":    func(e *AuditEntry) { e.Node = "node-2" },
		"seq":     func(e *AuditEntry) { e.Seq = 2 },
		"reason":  func(e *AuditEntry) { e.Reason = "x" },
	} {
		c := e
		change(&c)
		if auditSum(c) == sum {
			t.Errorf("a change of %s keeps the hash", name)
		}
	}
	e.ID = 99
	if auditSum(e) != sum {
		t.Error("the id of this database changes the hash")
	}
}

func TestAuditAppendRefuses(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	cases := []struct {
		name   string
		change func(*AuditEntry)
		want   string
	}{
		{"no node", func(e *AuditEntry) { e.Node = "" }, "needs a node"},
		{"no time", func(e *AuditEntry) { e.Time = time.Time{} }, "needs a node, a time"},
		{"no details", func(e *AuditEntry) { e.Details = nil }, "and details"},
		{"year 10000", func(e *AuditEntry) { e.Time = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }, "year 10000"},
		{"unknown kind", func(e *AuditEntry) { e.Kind = "package.steal" }, "FOREIGN KEY"},
		{"bad actor", func(e *AuditEntry) { e.Actor = "root" }, "CHECK"},
		{"details as a list", func(e *AuditEntry) { e.Details = []byte("[]") }, "CHECK"},
		{"details not JSON", func(e *AuditEntry) { e.Details = []byte("{") }, "CHECK"},
		{"long details", func(e *AuditEntry) {
			e.Details = []byte(`{"a":"` + strings.Repeat("x", 16400) + `"}`)
		}, "CHECK"},
		{"node in upper case", func(e *AuditEntry) { e.Node = "Node-1" }, "CHECK"},
		{"code with a space", func(e *AuditEntry) { e.Code = "cooldown active" }, "CHECK"},
		{"unknown port", func(e *AuditEntry) { e.Port = "metrics" }, "CHECK"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := sampleAudit(0)
			c.change(&e)
			err := s.WriteAudit(context.Background(), func(w *AuditWriter) error {
				_, err := w.Append(context.Background(), e)
				return err
			})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Append: %v, want %q", err, c.want)
			}
		})
	}
	if id, err := s.LastAuditID(context.Background()); err != nil || id != 0 {
		t.Errorf("a refused entry stayed: last id %d, %v", id, err)
	}
}

// TestAuditWithTheChange writes an entry in the transaction of a change: a failed change leaves no entry.
func TestAuditWithTheChange(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	stop := errors.New("stop")
	err := s.WriteAgreed(ctx, func(a *Agreed) error {
		if _, err := a.AuditLog().Append(ctx, sampleAudit(0)); err != nil {
			return err
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("WriteAgreed: %v", err)
	}
	if id, err := s.LastAuditID(ctx); err != nil || id != 0 {
		t.Errorf("the entry of a failed change stayed: last id %d, %v", id, err)
	}
}

func TestAuditTriggers(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	entries := appendAudit(t, s, 2)
	zero := "x'" + strings.Repeat("00", 32) + "'"
	last := "x'" + hex.EncodeToString(entries[1].Sum[:]) + "'"
	// row is an entry whose fields fit the schema, with the given place in the chain.
	row := func(id int, node string, seq int, prev string) string {
		return fmt.Sprintf("INSERT INTO audit_log VALUES (%d, '%s', %d, 1, 'login', 'system', '', '', '', '', '', "+
			"'', '', '', '', '{}', %s, %s)", id, node, seq, prev, zero)
	}
	for _, c := range []struct{ name, stmt, want string }{
		{"update", "UPDATE audit_log SET package = 'other'", "never changed"},
		{"delete", "DELETE FROM audit_log WHERE id = 2", "never deleted"},
		// The trigger of the order fires first; both refuse it.
		{"replace", "INSERT OR REPLACE" + strings.TrimPrefix(row(2, "node-2", 1, zero), "INSERT"), "next id"},
		{"replace in the chain", "INSERT OR REPLACE" + strings.TrimPrefix(row(3, "node-1", 2, zero), "INSERT"),
			"continues the chain"},
		{"id between", row(0, "node-1", 3, last), "next id"},
		{"id gap", row(9, "node-1", 3, last), "next id"},
		{"sequence gap", row(3, "node-1", 5, last), "continues the chain"},
		{"wrong hash before", row(3, "node-1", 3, zero), "continues the chain"},
		{"first entry without sequence 1", row(3, "node-2", 2, zero), "continues the chain"},
		{"first entry with a hash before", row(3, "node-2", 1, last), "continues the chain"},
		{"new kind", "INSERT INTO audit_kinds VALUES ('package.steal')", ""},
		{"replaced kind", "INSERT OR REPLACE INTO audit_kinds VALUES ('login')", "never replaced"},
		{"changed kind", "UPDATE audit_kinds SET kind = 'logon' WHERE kind = 'login'", "never changed"},
		{"deleted kind", "DELETE FROM audit_kinds WHERE kind = 'cache.pin'", "never deleted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := s.db.writable.Exec(c.stmt)
			if c.want == "" {
				// A later migration adds a kind this way.
				if err != nil {
					t.Fatalf("%s: %v", c.stmt, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s: %v, want %q", c.stmt, err, c.want)
			}
		})
	}
	c, err := s.VerifyAudit(context.Background(), AuditFilter{}, nil)
	if err != nil || c.Break != nil || c.Checked != 2 {
		t.Errorf("VerifyAudit after refused writes: %+v, %v", c, err)
	}
}

// TestAuditNeverReplaced checks the trigger that stops a replace on its own, without the triggers of the order and
// the chain, which refuse a replace first.
func TestAuditNeverReplaced(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	entries := appendAudit(t, s, 2)
	if _, err := s.db.writable.Exec("DROP TRIGGER audit_log_in_order; DROP TRIGGER audit_log_chain"); err != nil {
		t.Fatal(err)
	}
	prev := "x'" + hex.EncodeToString(entries[0].Sum[:]) + "'"
	for _, stmt := range []string{
		"INSERT OR REPLACE INTO audit_log VALUES (2, 'node-1', 3, 1, 'login', 'system', '', '', '', '', '', '', '', " +
			"'', '', '{}', " + prev + ", " + prev + ")",
		"INSERT OR REPLACE INTO audit_log VALUES (3, 'node-1', 2, 1, 'login', 'system', '', '', '', '', '', '', '', " +
			"'', '', '{}', " + prev + ", " + prev + ")",
	} {
		if _, err := s.db.writable.Exec(stmt); err == nil || !strings.Contains(err.Error(), "never replaced") {
			t.Errorf("%s: %v, want never replaced", stmt, err)
		}
	}
}

// TestOpenRefusesChangedGuards drops a guard trigger, or puts one of the same name in its place that guards
// nothing, as someone with the key and the file can.
func TestOpenRefusesChangedGuards(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, stmt, want string }{
		{"dropped", "DROP TRIGGER audit_log_never_deleted", "audit_log_never_deleted are missing"},
		{"no-op audit trigger", "DROP TRIGGER audit_log_never_changed; CREATE TRIGGER audit_log_never_changed " +
			"BEFORE UPDATE ON audit_log WHEN 0 BEGIN SELECT 1; END", "audit_log_never_changed differ"},
		{"no-op trigger of migration 1", "DROP TRIGGER hash_records_never_changed; CREATE TRIGGER " +
			"hash_records_never_changed BEFORE UPDATE ON hash_records WHEN 0 BEGIN SELECT RAISE(ABORT, " +
			"'a hash record is never changed'); END", "hash_records_never_changed differ"},
		{"no-op trigger of the runner", "DROP TRIGGER schema_migrations_forward; CREATE TRIGGER " +
			"schema_migrations_forward BEFORE INSERT ON schema_migrations WHEN 0 BEGIN SELECT 1; END",
			"schema_migrations_forward differ"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := tempDir(t)
			path := filepath.Join(dir, "mirror.db")
			key := writeKey(t, dir, "database.key")
			s := mustOpen(t, path, key)
			exec(t, s, c.stmt)
			mustClose(t, s)
			if _, err := Open(path, key, testOptions); !errors.Is(err, ErrSchemaDamaged) ||
				!strings.Contains(err.Error(), c.want) {
				t.Fatalf("Open: %v, want %v with %q", err, ErrSchemaDamaged, c.want)
			}
		})
	}
}

// TestGuardSQL checks that every guard trigger has its text in a migration, and that the text found in a new
// database is that text.
func TestGuardSQL(t *testing.T) {
	t.Parallel()
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	want := guardSQL(ms)
	for _, g := range guardTriggers {
		if !strings.HasPrefix(want[g[0]], "CREATE TRIGGER "+g[0]+" ") {
			t.Errorf("guard %s has no text in the migrations: %q", g[0], want[g[0]])
		}
	}
	s := newStore(t)
	if err := s.checkGuards(context.Background(), ms); err != nil {
		t.Fatal(err)
	}
	if got := createTriggers("CREATE TRIGGER x BEFORE DELETE ON t BEGIN SELECT 1; END"); len(got) != 0 {
		t.Errorf("a statement without END on its own line: %q", got)
	}
}

func TestCreateKey(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	key := filepath.Join(dir, "database.key")
	if err := CreateKey(key); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), key)
	mustClose(t, s)
	err := CreateKey(key)
	if !errors.Is(err, fs.ErrExist) || strings.Contains(err.Error(), dir) {
		t.Fatalf("second CreateKey: %v, want %v without the folder", err, fs.ErrExist)
	}
	if err := CreateKey(filepath.Join(dir, "missing", "database.key")); err == nil {
		t.Error("CreateKey in a missing folder passed")
	}
}

// TestCreateKeyIsAtomic checks that the key is written under another name and linked when whole, so a crash never
// leaves a short key under the name of the key.
func TestCreateKeyIsAtomic(t *testing.T) {
	dir := tempDir(t)
	key := filepath.Join(dir, "database.key")
	defer func(f func(string) (*os.File, error)) { createKeyFile = f }(createKeyFile)
	createKeyFile = func(p string) (*os.File, error) {
		if p == key {
			t.Error("the key is written under its own name")
		}
		f, err := os.Create(p)
		if err == nil {
			// A closed file fails the write, as a full disk would.
			err = f.Close()
		}
		return f, err
	}
	if err := CreateKey(key); err == nil {
		t.Fatal("a failed write passed")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("left %d files after a failed write", len(entries))
	}
}

func exec(t *testing.T, s *Store, stmts ...string) {
	t.Helper()
	for _, q := range stmts {
		if _, err := s.db.writable.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}
