// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	t.Cleanup(func() { mustClose(t, s) })
	return s
}

func putHashRecord(s *Store, r HashRecord) error {
	return s.WriteAgreed(context.Background(), func(a *Agreed) error { return a.PutHashRecord(context.Background(), r) })
}

func sampleRecord() HashRecord {
	return HashRecord{
		HashKey:   HashKey{Type: "npm", Package: "left-pad", Version: "1.3.0", File: "left-pad-1.3.0.tgz"},
		SHA256:    sha256.Sum256([]byte("left-pad")),
		Size:      8,
		Published: time.Date(2018, 4, 9, 1, 0, 0, 123456789, time.UTC),
		FirstSeen: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
		Source:    FromUpstream,
	}
}

func TestHashRecordPutOnce(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	r := sampleRecord()
	if err := putHashRecord(s, r); err != nil {
		t.Fatal(err)
	}
	got, err := s.HashRecord(ctx, r.HashKey)
	if err != nil {
		t.Fatal(err)
	}
	want := r
	// The store keeps microseconds.
	want.Published = r.Published.Truncate(time.Microsecond)
	if got != want {
		t.Errorf("read %+v, want %+v", got, want)
	}

	// The same file seen again later, from another source, is no change.
	again := r
	again.FirstSeen = r.FirstSeen.Add(time.Hour)
	again.Source = FromFirstDownload
	if err := putHashRecord(s, again); err != nil {
		t.Errorf("a second put of the same hash: %v", err)
	}

	otherHash := r
	otherHash.SHA256[0] ^= 1
	otherSize := r
	otherSize.Size++
	otherTime := r
	otherTime.Published = r.Published.Add(-time.Hour)
	noTime := r
	noTime.Published = time.Time{}
	both := otherHash
	both.Published = otherTime.Published
	for _, c := range []struct {
		name string
		put  HashRecord
		want error
	}{
		{"other hash", otherHash, ErrHashMismatch},
		{"other size", otherSize, ErrHashMismatch},
		{"earlier publish time", otherTime, ErrPublishTimeChanged},
		{"no publish time", noTime, ErrPublishTimeChanged},
		{"hash and time", both, ErrHashMismatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := putHashRecord(s, c.put)
			var conflict *HashRecordConflict
			if !errors.Is(err, c.want) || !errors.As(err, &conflict) {
				t.Fatalf("put: %v, want %v", err, c.want)
			}
			if conflict.Stored != want {
				t.Errorf("the error carries %+v, want the stored record", conflict.Stored)
			}
			if !strings.Contains(err.Error(), `"left-pad"`) {
				t.Errorf("the error %q does not name the package", err)
			}
			if got, err := s.HashRecord(ctx, r.HashKey); err != nil || got != want {
				t.Errorf("after the refused put: %+v, %v", got, err)
			}
		})
	}
}

func TestHashRecordWithoutPublishTime(t *testing.T) {
	s := newStore(t)
	r := sampleRecord()
	r.Published = time.Time{}
	if err := putHashRecord(s, r); err != nil {
		t.Fatal(err)
	}
	got, err := s.HashRecord(context.Background(), r.HashKey)
	if err != nil || !got.Published.IsZero() {
		t.Fatalf("read %+v, %v; want no publish time", got, err)
	}
	if err := putHashRecord(s, r); err != nil {
		t.Errorf("a second put without a time: %v", err)
	}
	// The first sight decided: a time the upstream states later does not fill the gap.
	withTime := r
	withTime.Published = time.Date(2018, 4, 9, 0, 0, 0, 0, time.UTC)
	if err := putHashRecord(s, withTime); !errors.Is(err, ErrPublishTimeChanged) {
		t.Errorf("put with a time: %v, want ErrPublishTimeChanged", err)
	}
}

func TestHashRecordNotFound(t *testing.T) {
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
		{"far future", edit(func(r *HashRecord) { r.Published = time.Date(300000, 1, 1, 0, 0, 0, 0, time.UTC) }),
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
	s := newStore(t)
	r := sampleRecord()
	if err := putHashRecord(s, r); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("0", 64)
	for _, c := range []struct{ name, stmt, want string }{
		{"update", "UPDATE hash_records SET sha256 = '" + other + "'", "never changed"},
		{"update of the time", "UPDATE hash_records SET published_at = NULL", "never changed"},
		{"delete", "DELETE FROM hash_records", "never deleted"},
		{"replace", "INSERT OR REPLACE INTO hash_records VALUES ('npm', 'left-pad', '1.3.0', 'left-pad-1.3.0.tgz', '" +
			other + "', 1, NULL, 1, 'upstream')", "never replaced"},
		{"upsert", "INSERT INTO hash_records VALUES ('npm', 'left-pad', '1.3.0', 'left-pad-1.3.0.tgz', '" + other +
			"', 1, NULL, 1, 'upstream') ON CONFLICT DO UPDATE SET sha256 = excluded.sha256", "never replaced"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := s.db.Exec(c.stmt)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s: %v, want %q", c.stmt, err, c.want)
			}
		})
	}
	got, err := s.HashRecord(context.Background(), r.HashKey)
	if err != nil || got.SHA256 != r.SHA256 || got.Published.IsZero() {
		t.Errorf("the record changed: %+v, %v", got, err)
	}
}

func TestWriteAgreedRollsBack(t *testing.T) {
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
