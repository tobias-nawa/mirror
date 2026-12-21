// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// migrated is a new database with every migration applied, and its key, made once per test binary. A new database
// applies each migration in a commit of its own, and on the Windows runner of CI a commit takes about 0.1 s
// (issue #303). A copy of this one needs no commit. The tests of the migrations open a new database with mustOpen.
var migrated struct {
	once    sync.Once
	db, key []byte
	err     error
}

// newStore opens a copy of the migrated database in a new private folder.
func newStore(t *testing.T) *Store {
	t.Helper()
	migrated.once.Do(func() { migrated.db, migrated.key, migrated.err = createMigrated(t.TempDir()) })
	if migrated.err != nil {
		t.Fatal(migrated.err)
	}
	dir := tempDir(t)
	key, db := filepath.Join(dir, "database.key"), filepath.Join(dir, "mirror.db")
	writePrivate(t, key, migrated.key)
	writePrivate(t, db, migrated.db)
	s := mustOpen(t, db, key)
	t.Cleanup(func() { mustClose(t, s) })
	return s
}

// createMigrated creates a database and its key in dir and returns the bytes of both.
func createMigrated(dir string) (db, key []byte, err error) {
	keyFile, dbFile := filepath.Join(dir, "database.key"), filepath.Join(dir, "data", "mirror.db")
	if err := CreateKey(keyFile); err != nil {
		return nil, nil, err
	}
	s, err := Open(dbFile, keyFile, testOptions)
	if err != nil {
		return nil, nil, err
	}
	if err := s.Close(); err != nil {
		return nil, nil, err
	}
	if key, err = os.ReadFile(keyFile); err != nil {
		return nil, nil, err
	}
	db, err = os.ReadFile(dbFile)
	return db, key, err
}

func putHashRecord(s *Store, r HashRecord) error {
	return s.WriteAgreed(context.Background(), func(a *Agreed) error { return a.PutHashRecord(context.Background(), r) })
}

func sampleRecord() HashRecord {
	return HashRecord{
		HashKey:     HashKey{Type: "npm", Package: "left-pad", Version: "1.3.0", File: "left-pad-1.3.0.tgz"},
		SHA256:      sha256.Sum256([]byte("left-pad")),
		Size:        8,
		TypeHashAlg: "sha512",
		TypeHash:    "integrity-value",
		FirstSeen:   time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
		Source:      FromUpstream,
	}
}

func TestHashRecordPutOnce(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	r := sampleRecord()
	if err := putHashRecord(s, r); err != nil {
		t.Fatal(err)
	}
	got, err := s.HashRecord(ctx, r.HashKey)
	if err != nil || got != r {
		t.Fatalf("read %+v, %v; want %+v", got, err, r)
	}

	// The same file seen again later, from another source, is no change.
	again := r
	again.FirstSeen = r.FirstSeen.Add(time.Hour)
	again.Source = FromFirstDownload
	if err := putHashRecord(s, again); err != nil {
		t.Errorf("a second put of the same hash: %v", err)
	}

	edit := func(f func(*HashRecord)) HashRecord {
		c := r
		f(&c)
		return c
	}
	for _, c := range []struct {
		name string
		put  HashRecord
	}{
		{"other hash", edit(func(c *HashRecord) { c.SHA256[0] ^= 1 })},
		{"other size", edit(func(c *HashRecord) { c.Size++ })},
		{"other type hash", edit(func(c *HashRecord) { c.TypeHash = "other" })},
		{"other algorithm", edit(func(c *HashRecord) { c.TypeHashAlg = "sha1" })},
		{"no type hash", edit(func(c *HashRecord) { c.TypeHashAlg, c.TypeHash = "", "" })},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := putHashRecord(s, c.put)
			var conflict *HashRecordConflict
			if !errors.Is(err, ErrHashMismatch) || !errors.As(err, &conflict) {
				t.Fatalf("put: %v, want ErrHashMismatch", err)
			}
			if conflict.Stored != r {
				t.Errorf("the error carries %+v, want the stored record", conflict.Stored)
			}
			if !strings.Contains(err.Error(), `"left-pad"`) {
				t.Errorf("the error %q does not name the package", err)
			}
			if got, err := s.HashRecord(ctx, r.HashKey); err != nil || got != r {
				t.Errorf("after the refused put: %+v, %v", got, err)
			}
		})
	}
}

// TestGoModuleTrustOnFirstUse stores the h1 hash of the first download of a private Go module, so a later
// download, or a go.sum line, is compared with it (decision 0042).
func TestGoModuleTrustOnFirstUse(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	r := HashRecord{
		HashKey:     HashKey{Type: "go", Package: "corp.example/lib", Version: "v1.0.0", File: "v1.0.0.zip"},
		SHA256:      sha256.Sum256([]byte("zip")),
		Size:        3,
		TypeHashAlg: "h1",
		TypeHash:    "first-download-hash=",
		FirstSeen:   time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
		Source:      FromFirstDownload,
	}
	if err := putHashRecord(s, r); err != nil {
		t.Fatal(err)
	}
	later := r
	later.TypeHash = "another-hash="
	if err := putHashRecord(s, later); !errors.Is(err, ErrHashMismatch) {
		t.Errorf("a second download with another h1: %v, want ErrHashMismatch", err)
	}
	plain := r
	plain.HashKey.File = "v1.0.0.mod"
	plain.TypeHashAlg, plain.TypeHash = "", ""
	if err := putHashRecord(s, plain); err != nil {
		t.Errorf("a record without a type hash: %v", err)
	}
	if got, err := s.HashRecord(context.Background(), plain.HashKey); err != nil || got != plain {
		t.Errorf("read %+v, %v; want %+v", got, err, plain)
	}
}

func TestHashRecordNotFound(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	key := sampleRecord().HashKey
	if _, err := s.HashRecord(context.Background(), key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("HashRecord: %v, want ErrNotFound", err)
	}
	// The identity is the same on every mirror and compared byte for byte.
	if err := putHashRecord(s, sampleRecord()); err != nil {
		t.Fatal(err)
	}
	for _, k := range []HashKey{
		{"npm", "Left-Pad", "1.3.0", "left-pad-1.3.0.tgz"},
		{"npm", "left-pad", "1.3.1", "left-pad-1.3.0.tgz"},
		{"npm", "left-pad", "1.3.0", "left-pad-1.3.1.tgz"},
		{"pypi", "left-pad", "1.3.0", "left-pad-1.3.0.tgz"},
	} {
		if _, err := s.HashRecord(context.Background(), k); !errors.Is(err, ErrNotFound) {
			t.Errorf("HashRecord(%v): %v, want ErrNotFound", k, err)
		}
	}
}

func TestHashRecordRefusesInput(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	edit := func(f func(*HashRecord)) HashRecord {
		r := sampleRecord()
		f(&r)
		return r
	}
	cases := []struct {
		name string
		r    HashRecord
		want string
	}{
		{"no type", edit(func(r *HashRecord) { r.Type = "" }), "needs a package type"},
		{"no package", edit(func(r *HashRecord) { r.Package = "" }), "needs a package type"},
		{"no version", edit(func(r *HashRecord) { r.Version = "" }), "needs a package type"},
		{"no file", edit(func(r *HashRecord) { r.File = "" }), "needs a package type"},
		{"negative size", edit(func(r *HashRecord) { r.Size = -1 }), "size -1"},
		{"no first sight", edit(func(r *HashRecord) { r.FirstSeen = time.Time{} }), "time it was first seen"},
		{"no source", edit(func(r *HashRecord) { r.Source = "" }), "source"},
		{"algorithm without hash", edit(func(r *HashRecord) { r.TypeHash = "" }), "both its algorithm"},
		{"hash without algorithm", edit(func(r *HashRecord) { r.TypeHashAlg = "" }), "both its algorithm"},
		{"far future", edit(func(r *HashRecord) { r.FirstSeen = time.Date(300000, 1, 1, 0, 0, 0, 0, time.UTC) }),
			"year 300000"},
		{"unknown type", edit(func(r *HashRecord) { r.Type = "gem" }), "CHECK"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := putHashRecord(s, c.r)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("put: %v, want an error with %q", err, c.want)
			}
			if _, err := s.HashRecord(context.Background(), c.r.HashKey); !errors.Is(err, ErrNotFound) {
				t.Errorf("a refused record was stored: %v", err)
			}
		})
	}
}

func TestHashRecordTriggers(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	r := sampleRecord()
	if err := putHashRecord(s, r); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("0", 64)
	for _, c := range []struct{ name, stmt, want string }{
		{"update", "UPDATE hash_records SET sha256 = '" + other + "'", "never changed"},
		{"update of the type hash", "UPDATE hash_records SET type_hash = NULL, type_hash_alg = NULL", "never changed"},
		{"delete", "DELETE FROM hash_records", "never deleted"},
		{"replace", "INSERT OR REPLACE INTO hash_records VALUES ('npm', 'left-pad', '1.3.0', 'left-pad-1.3.0.tgz', '" +
			other + "', 1, NULL, NULL, 1, 'upstream')", "never replaced"},
		{"upsert", "INSERT INTO hash_records VALUES ('npm', 'left-pad', '1.3.0', 'left-pad-1.3.0.tgz', '" + other +
			"', 1, NULL, NULL, 1, 'upstream') ON CONFLICT DO UPDATE SET sha256 = excluded.sha256", "never replaced"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := s.db.writable.Exec(c.stmt)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s: %v, want %q", c.stmt, err, c.want)
			}
		})
	}
	got, err := s.HashRecord(context.Background(), r.HashKey)
	if err != nil || got != r {
		t.Errorf("the record changed: %+v, %v", got, err)
	}
}

func TestWriteAgreedRollsBack(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	stop := errors.New("stop")
	err := s.WriteAgreed(ctx, func(a *Agreed) error {
		if err := a.PutHashRecord(ctx, sampleRecord()); err != nil {
			return err
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("WriteAgreed: %v, want the error of fn", err)
	}
	if _, err := s.HashRecord(ctx, sampleRecord().HashKey); !errors.Is(err, ErrNotFound) {
		t.Errorf("the record of a failed change stayed: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.WriteAgreed(canceled, func(*Agreed) error { return nil }); err == nil {
		t.Error("WriteAgreed with a canceled context passed")
	}
}
