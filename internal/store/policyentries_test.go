// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var entryAt = time.Date(2026, 12, 21, 9, 0, 0, 123456789, time.UTC)

func sampleEntry(level, scope, pkg, version string) PolicyEntry {
	return PolicyEntry{Level: level, Scope: scope, Type: "npm", Package: pkg, Version: version, Reason: "incident 7",
		CreatedBy: "token:1111222233334444", CreatedAt: entryAt}
}

func addEntry(t *testing.T, s *Store, list EntryList, e PolicyEntry) PolicyEntry {
	t.Helper()
	var out PolicyEntry
	err := write(s, func(ctx context.Context, a *Agreed) error {
		var err error
		out, err = a.AddPolicyEntry(ctx, list, e)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPolicyEntries(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	typeEntry := addEntry(t, s, DenyEntries, sampleEntry(LevelType, "npm", "evil-*", ""))
	mirrorEntry := addEntry(t, s, DenyEntries, sampleEntry(LevelMirror, "npm-main", "axios", "1.14.1"))
	other := addEntry(t, s, DenyEntries, sampleEntry(LevelMirror, "npm-other", "axios", ""))
	allow := addEntry(t, s, AllowEntries, sampleEntry(LevelType, "npm", "evil-pkg", "1.0.0"))
	want := sampleEntry(LevelType, "npm", "evil-*", "")
	want.ID, want.CreatedAt = 1, entryAt.Truncate(time.Microsecond)
	if typeEntry != want || mirrorEntry.ID != 2 {
		t.Fatalf("added: %+v %+v", typeEntry, mirrorEntry)
	}
	for _, c := range []struct {
		list           EntryList
		ofType, mirror string
		want           []PolicyEntry
	}{
		{DenyEntries, "npm", "npm-main", []PolicyEntry{typeEntry, mirrorEntry}},
		{DenyEntries, "", "", []PolicyEntry{typeEntry, mirrorEntry, other}},
		{AllowEntries, "npm", "npm-main", []PolicyEntry{allow}},
		{AllowEntries, "go", "go-main", nil},
	} {
		if got, err := s.PolicyEntries(ctx, c.list, c.ofType, c.mirror); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%d %s %s: %+v, %v", c.list, c.ofType, c.mirror, got, err)
		}
	}
	if got, err := s.PolicyEntry(ctx, DenyEntries, mirrorEntry.ID); err != nil || got != mirrorEntry {
		t.Errorf("one entry: %+v, %v", got, err)
	}
	// The id of a deny entry names no allow entry: the lists are apart.
	if _, err := s.PolicyEntry(ctx, AllowEntries, mirrorEntry.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("an id of the other list: %v", err)
	}
}

func TestRemovePolicyEntry(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	other := addEntry(t, s, DenyEntries, sampleEntry(LevelMirror, "npm-other", "axios", ""))
	err := write(s, func(ctx context.Context, a *Agreed) error {
		in, err := a.PolicyEntry(ctx, DenyEntries, other.ID)
		list, lerr := a.PolicyEntries(ctx, DenyEntries, "go", "npm-other")
		if err != nil || lerr != nil || in != other || !reflect.DeepEqual(list, []PolicyEntry{other}) {
			t.Errorf("in the transaction: %+v %+v, %v %v", in, list, err, lerr)
		}
		return a.RemovePolicyEntry(ctx, DenyEntries, other.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PolicyEntry(ctx, DenyEntries, other.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed entry: %v", err)
	}
	err = write(s, func(ctx context.Context, a *Agreed) error { return a.RemovePolicyEntry(ctx, DenyEntries, other.ID) })
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("a second removal: %v", err)
	}
}

func TestPolicyEntryRefused(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	addEntry(t, s, DenyEntries, sampleEntry(LevelType, "npm", "evil", "1.0.0"))
	for _, c := range []struct {
		name string
		list EntryList
		e    PolicyEntry
		want string
	}{
		{"unknown list", 0, sampleEntry(LevelType, "npm", "a", ""), "unknown list"},
		{"unknown level", DenyEntries, sampleEntry("node", "npm", "a", ""), "package type or on a mirror"},
		{"no reason", DenyEntries, PolicyEntry{Level: LevelType, Scope: "npm", Type: "npm", Package: "a",
			CreatedBy: "x", CreatedAt: entryAt}, "needs a scope"},
		{"no type", DenyEntries, PolicyEntry{Level: LevelMirror, Scope: "m", Package: "a", Reason: "r",
			CreatedBy: "x", CreatedAt: entryAt}, "package type"},
		{"type level of another type", DenyEntries, PolicyEntry{Level: LevelType, Scope: "npm", Type: "go",
			Package: "a", Reason: "r", CreatedBy: "x", CreatedAt: entryAt}, "has that type"},
		{"no time", DenyEntries, PolicyEntry{Level: LevelType, Scope: "npm", Type: "npm", Package: "a", Reason: "r",
			CreatedBy: "x"}, "the time"},
		{"year 10000", DenyEntries, PolicyEntry{Level: LevelType, Scope: "npm", Type: "npm", Package: "a",
			Reason: "r", CreatedBy: "x", CreatedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}, "year"},
		{"same key", DenyEntries, sampleEntry(LevelType, "npm", "evil", "1.0.0"), "never replaced"},
		{"prefix in an allow entry", AllowEntries, sampleEntry(LevelType, "npm", "evil*", ""), "CHECK"},
	} {
		err := write(s, func(ctx context.Context, a *Agreed) error {
			_, err := a.AddPolicyEntry(ctx, c.list, c.e)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	ctx := context.Background()
	if _, err := s.PolicyEntries(ctx, 9, "", ""); err == nil {
		t.Error("PolicyEntries of an unknown list")
	}
	if _, err := s.PolicyEntry(ctx, 9, 1); err == nil {
		t.Error("PolicyEntry of an unknown list")
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.RemovePolicyEntry(ctx, 9, 1) }); err == nil {
		t.Error("RemovePolicyEntry of an unknown list")
	}
}

// TestPolicyEntriesFail: every read and write of entries reports a database that fails.
func TestPolicyEntriesFail(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	e := addEntry(t, s, DenyEntries, sampleEntry(LevelType, "npm", "evil", ""))
	sweep(t, "PolicyEntries", func(ctx context.Context) error {
		_, err := s.PolicyEntries(ctx, DenyEntries, "npm", "m")
		return err
	})
	sweep(t, "PolicyEntry", func(ctx context.Context) error {
		_, err := s.PolicyEntry(ctx, DenyEntries, e.ID)
		return err
	})
	n := 0
	sweep(t, "AddPolicyEntry", func(ctx context.Context) error {
		n++
		return s.WriteAgreed(ctx, func(a *Agreed) error {
			_, err := a.AddPolicyEntry(ctx, AllowEntries, sampleEntry(LevelType, "npm", "p"+strings.Repeat("x", n), ""))
			return err
		})
	})
	sweep(t, "CountPolicyEntries", func(ctx context.Context) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error {
			_, err := a.CountPolicyEntries(ctx, DenyEntries, LevelType, "npm")
			return err
		})
	})
	sweep(t, "RemovePolicyEntry", func(ctx context.Context) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error { return a.RemovePolicyEntry(ctx, DenyEntries, e.ID) })
	})
}

// TestPolicyEntryIDsNeverReused: the id of a removed entry is not given to the next one, so an id in the audit log
// names one entry forever.
func TestPolicyEntryIDsNeverReused(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	first := addEntry(t, s, DenyEntries, sampleEntry(LevelType, "npm", "a", ""))
	err := write(s, func(ctx context.Context, a *Agreed) error { return a.RemovePolicyEntry(ctx, DenyEntries, first.ID) })
	if err != nil {
		t.Fatal(err)
	}
	if next := addEntry(t, s, DenyEntries, sampleEntry(LevelType, "npm", "b", "")); next.ID <= first.ID {
		t.Errorf("id %d after the removal of id %d", next.ID, first.ID)
	}
}

// TestEntryChanges: every add and every removal counts up, at the commit and not before; a transaction that fails
// counts nothing, and Open reads the count of the database.
func TestEntryChanges(t *testing.T) {
	t.Parallel()
	s, dir := rawStore(t)
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(context.Background(), ms, testOptions); err != nil {
		t.Fatal(err)
	}
	if s.EntryChanges() != 0 {
		t.Fatalf("count %d in a new database", s.EntryChanges())
	}
	e := addEntry(t, s, DenyEntries, sampleEntry(LevelType, "npm", "a", ""))
	addEntry(t, s, AllowEntries, sampleEntry(LevelMirror, "m", "b", ""))
	if got := s.EntryChanges(); got != 2 {
		t.Errorf("count %d after two entries", got)
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		if err := a.RemovePolicyEntry(ctx, DenyEntries, e.ID); err != nil {
			return err
		}
		if s.EntryChanges() != 2 {
			t.Error("the count moved before the commit")
		}
		return errors.New("roll back")
	})
	if err == nil || s.EntryChanges() != 2 {
		t.Errorf("a rolled back removal: %v, count %d", err, s.EntryChanges())
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.RemovePolicyEntry(ctx, DenyEntries, e.ID) }); err != nil {
		t.Fatal(err)
	}
	s.noteEntryChanges(1)
	path := s.path
	if got := s.EntryChanges(); got != 3 {
		t.Errorf("count %d after a removal and an older note", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path, filepath.Join(dir, "database.key"), testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, again)
	if got := again.EntryChanges(); got != 3 {
		t.Errorf("count %d after Open", got)
	}
}

// TestEntryChangesOfAClosedDatabase: a failed read of the count keeps the count the store holds.
func TestEntryChangesOfAClosedDatabase(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	s.noteEntryChanges(3)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.loadEntryChanges(context.Background()); err == nil || s.EntryChanges() != 3 {
		t.Errorf("a read of a closed database: %v, count %d", err, s.EntryChanges())
	}
}

// TestPolicyEntryCap: a list holds at most MaxEntriesPerScope entries on one scope; another scope still takes one.
func TestPolicyEntryCap(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	_, err := s.db.writable.Exec("WITH RECURSIVE i(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM i WHERE n < ?) "+
		"INSERT INTO deny_entries (level, scope, type, package, reason, created_by, created_at) "+
		"SELECT 'mirror', 'm', 'npm', 'p' || n, 'r', 'x', 1 FROM i", MaxEntriesPerScope)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	err = write(s, func(ctx context.Context, a *Agreed) error {
		var err error
		n, err = a.CountPolicyEntries(ctx, DenyEntries, LevelMirror, "m")
		return err
	})
	if err != nil || n != MaxEntriesPerScope {
		t.Fatalf("count %d, %v", n, err)
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		_, err := a.AddPolicyEntry(ctx, DenyEntries, sampleEntry(LevelMirror, "m", "one-more", ""))
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "10000 entries") {
		t.Errorf("one more entry: %v", err)
	}
	addEntry(t, s, DenyEntries, sampleEntry(LevelMirror, "other", "one-more", ""))
	err = write(s, func(ctx context.Context, a *Agreed) error {
		_, err := a.CountPolicyEntries(ctx, 9, LevelMirror, "m")
		return err
	})
	if err == nil {
		t.Error("a count of an unknown list")
	}
}
