// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// useRow is a row of blob_uses with the state of its blob.
type useRow struct {
	since, served int64
	state         string
}

func readUse(t *testing.T, s *Store, mirror, sum string) (useRow, bool) {
	t.Helper()
	var r useRow
	err := s.db.QueryRowContext(context.Background(), `SELECT u.used_since, u.last_served_at, b.state
		FROM blob_uses u JOIN blobs b ON b.sha256 = u.sha256 WHERE u.mirror = ? AND u.sha256 = ?`, mirror, sum).
		Scan(&r.since, &r.served, &r.state)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return r, true
}

// TestRecordStoredBlob: a store records the blob as present and the use with its start and its serve; a second
// store keeps the start and takes the later serve, and makes an absent blob present again.
func TestRecordStoredBlob(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.RecordStoredBlob(ctx, BlobServe{Mirror: "m", SHA256: sumA, Size: 10, At: time.UnixMicro(5)}); err != nil {
		t.Fatal(err)
	}
	if got, ok := readUse(t, s, "m", sumA); !ok || got != (useRow{5, 5, "present"}) {
		t.Fatalf("use = %+v, %v", got, ok)
	}
	if err := s.MarkBlobAbsent(ctx, sumA); err != nil {
		t.Fatal(err)
	}
	if got, _ := readUse(t, s, "m", sumA); got.state != "absent" {
		t.Fatalf("state = %q after MarkBlobAbsent", got.state)
	}
	if err := s.RecordStoredBlob(ctx, BlobServe{Mirror: "m", SHA256: sumA, Size: 10, At: time.UnixMicro(9)}); err != nil {
		t.Fatal(err)
	}
	if got, _ := readUse(t, s, "m", sumA); got != (useRow{5, 9, "present"}) {
		t.Errorf("use after a second store = %+v", got)
	}
	if err := s.MarkBlobAbsent(ctx, sumB); err != nil {
		t.Errorf("MarkBlobAbsent of an unknown blob: %v", err)
	}
}

// TestRecordBlobServes: a serve adds a blob the database does not know, never moves a serve back, and gives an
// absent blob no use.
func TestRecordBlobServes(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.RecordStoredBlob(ctx, BlobServe{Mirror: "m", SHA256: sumB, Size: 1, At: time.UnixMicro(3)}); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkBlobAbsent(ctx, sumB); err != nil {
		t.Fatal(err)
	}
	err := s.RecordBlobServes(ctx, []BlobServe{
		{Mirror: "m", SHA256: sumA, Size: 10, At: time.UnixMicro(8)},
		{Mirror: "n", SHA256: sumA, Size: 10, At: time.UnixMicro(6)},
		{Mirror: "n", SHA256: sumB, Size: 1, At: time.UnixMicro(9)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordBlobServes(ctx, []BlobServe{{Mirror: "m", SHA256: sumA, Size: 10, At: time.UnixMicro(7)}}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		mirror, sum string
		want        useRow
		ok          bool
	}{
		{"m", sumA, useRow{8, 8, "present"}, true},
		{"n", sumA, useRow{6, 6, "present"}, true},
		{"n", sumB, useRow{}, false},
		{"m", sumB, useRow{3, 3, "absent"}, true},
	} {
		if got, ok := readUse(t, s, c.mirror, c.sum); ok != c.ok || got != c.want {
			t.Errorf("use of %s by %s = %+v, %v; want %+v, %v", c.sum[:1], c.mirror, got, ok, c.want, c.ok)
		}
	}
	b, err := s.BlobOf(ctx, sumA)
	if err != nil || b.Size != 10 || !b.StoredAt.Equal(time.UnixMicro(8)) {
		t.Errorf("BlobOf = %+v, %v", b, err)
	}
	if err := s.RecordBlobServes(ctx, nil); err != nil {
		t.Errorf("an empty batch: %v", err)
	}
}

// TestBlobServeRefused: a serve without a mirror, with a negative size, a time out of range, or a name that is not
// a sha256 writes nothing.
func TestBlobServeRefused(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	at := time.UnixMicro(1)
	for name, b := range map[string]BlobServe{
		"no mirror":     {SHA256: sumA, At: at},
		"negative size": {Mirror: "m", SHA256: sumA, Size: -1, At: at},
		"year 10000":    {Mirror: "m", SHA256: sumA, At: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
		"bad name":      {Mirror: "m", SHA256: "x", At: at},
	} {
		if err := s.RecordStoredBlob(ctx, b); err == nil {
			t.Errorf("%s: RecordStoredBlob passed", name)
		}
		if err := s.RecordBlobServes(ctx, []BlobServe{b}); err == nil {
			t.Errorf("%s: RecordBlobServes passed", name)
		}
	}
	if _, ok := readUse(t, s, "m", sumA); ok {
		t.Error("a refused serve left a use")
	}
}

// TestBlobUseWritesFail: every write fails with the context of the call or a closed database.
func TestBlobUseWritesFail(t *testing.T) {
	s := newStore(t)
	b := BlobServe{Mirror: "m", SHA256: sumA, Size: 1, At: time.UnixMicro(1)}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.RecordStoredBlob(ended, b); err == nil {
		t.Error("RecordStoredBlob with an ended context passed")
	}
	if err := s.RecordBlobServes(ended, []BlobServe{b}); err == nil {
		t.Error("RecordBlobServes with an ended context passed")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkBlobAbsent(context.Background(), sumA); err == nil {
		t.Error("MarkBlobAbsent on a closed database passed")
	}
}

// seedUses stores the blob of the sample record with two uses, one of them pinned, a blob of sumA with one use,
// and a blob of sumB without one, and returns the sha256 of the sample record.
func seedUses(t *testing.T, s *Store) string {
	t.Helper()
	ctx := context.Background()
	rec := sampleRecord()
	sum := hex.EncodeToString(rec.SHA256[:])
	if err := putHashRecord(s, rec); err != nil {
		t.Fatal(err)
	}
	for _, b := range []BlobServe{
		{Mirror: "npm-main", SHA256: sum, Size: 8, At: time.UnixMicro(5)},
		{Mirror: "npm-other", SHA256: sum, Size: 8, At: time.UnixMicro(4)},
		{Mirror: "m", SHA256: sumA, Size: 3, At: time.UnixMicro(2)},
	} {
		if err := s.RecordStoredBlob(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	err := errors.Join(
		s.RecordBlobServes(ctx, []BlobServe{{Mirror: "npm-main", SHA256: sum, Size: 8, At: time.UnixMicro(9)}}),
		s.PutBlob(ctx, sumB, 7, time.UnixMicro(1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.writable.ExecContext(ctx, "INSERT INTO pins (mirror, type, package, version, pinned_by, pinned_at) "+
		"VALUES ('npm-main', 'npm', 'left-pad', NULL, 'alice', 1)"); err != nil {
		t.Fatal(err)
	}
	return sum
}

// TestUsesOfBlobs: the uses of present blobs with their size, last use, and pin.
func TestUsesOfBlobs(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	sum := seedUses(t, s)
	uses, err := s.UsesOfBlobs(ctx)
	if err != nil || len(uses) != 3 {
		t.Fatalf("UsesOfBlobs = %+v, %v", uses, err)
	}
	want := UseOfBlob{Mirror: "npm-main", SHA256: sum, Size: 8, LastUsed: time.UnixMicro(9).UTC(), Pinned: true}
	if got := uses[0]; got != want || uses[1].Pinned || uses[1].Mirror != "npm-other" {
		t.Errorf("uses %+v", uses)
	}
	if one, err := s.UsesOfBlobs(ctx, sumA); err != nil || len(one) != 1 || one[0].Mirror != "m" {
		t.Errorf("UsesOfBlobs(sumA) = %+v, %v", one, err)
	}
}

// TestUnusedBlobsAndBlobsOfPackage: the blobs without a use, and the blobs of a package or a version.
func TestUnusedBlobsAndBlobsOfPackage(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	sum := seedUses(t, s)
	if unused, err := s.UnusedBlobs(ctx); err != nil || len(unused) != 1 || unused[0] != (UnusedBlob{sumB, 7}) {
		t.Errorf("UnusedBlobs = %+v, %v", unused, err)
	}
	for version, want := range map[string]string{"": sum, "1.3.0": sum, "9.9.9": ""} {
		got, err := s.BlobsOfPackage(ctx, "npm", "left-pad", version)
		if err != nil || strings.Join(got, "") != want {
			t.Errorf("BlobsOfPackage(%q) = %v, %v", version, got, err)
		}
	}
}

// TestPinned: a pin of the database covers the use of its mirror, and any use of the blob for "".
func TestPinned(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	sum := seedUses(t, s)
	for _, tt := range []struct {
		mirror, sum string
		want        bool
	}{{"npm-main", sum, true}, {"npm-other", sum, false}, {"", sum, true}, {"", sumA, false}} {
		err := s.WriteAudit(ctx, func(w *AuditWriter) error {
			got, err := w.Cache().Pinned(ctx, tt.mirror, tt.sum)
			if err == nil && got != tt.want {
				t.Errorf("Pinned(%q, %s) = %v", tt.mirror, tt.sum[:4], got)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestCacheWriter: ending a use counts the uses left, and a blob is dropped only once no use of it is left.
func TestCacheWriter(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for _, m := range []string{"a", "b"} {
		if err := s.RecordStoredBlob(ctx, BlobServe{Mirror: m, SHA256: sumA, Size: 1, At: time.UnixMicro(1)}); err != nil {
			t.Fatal(err)
		}
	}
	err := s.WriteAudit(ctx, func(w *AuditWriter) error {
		c := w.Cache()
		left, err := c.EndUse(ctx, "a", sumA)
		if err != nil || left != 1 {
			return errors.Join(err, errors.New("a use should be left"))
		}
		if dropped, err := c.DropBlob(ctx, sumA); err != nil || dropped {
			return errors.Join(err, errors.New("a blob with a use was dropped"))
		}
		if err := c.EndUses(ctx, sumA); err != nil {
			return err
		}
		if dropped, err := c.DropBlob(ctx, sumA); err != nil || !dropped {
			return errors.Join(err, errors.New("a blob without a use was kept"))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.BlobOf(ctx, sumA); !errors.Is(err, ErrNotFound) {
		t.Errorf("BlobOf after the drop: %v", err)
	}
}

// TestCacheWritesFail: each write and read of the uses fails with an ended context or a closed database.
func TestCacheWritesFail(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	ended, cancel := context.WithCancel(ctx)
	cancel()
	for name, fn := range map[string]func(w *CacheWriter) error{
		"EndUse":   func(w *CacheWriter) error { _, err := w.EndUse(ended, "a", sumA); return err },
		"DropBlob": func(w *CacheWriter) error { _, err := w.DropBlob(ended, sumA); return err },
		"EndUses":  func(w *CacheWriter) error { return w.EndUses(ended, sumA) },
		"Pinned":   func(w *CacheWriter) error { _, err := w.Pinned(ended, "a", sumA); return err },
	} {
		if err := s.WriteAudit(ctx, func(w *AuditWriter) error { return fn(w.Cache()) }); err == nil {
			t.Errorf("%s with an ended context passed", name)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for name, fn := range map[string]func() error{
		"UsesOfBlobs":    func() error { _, err := s.UsesOfBlobs(ctx); return err },
		"UnusedBlobs":    func() error { _, err := s.UnusedBlobs(ctx); return err },
		"BlobsOfPackage": func() error { _, err := s.BlobsOfPackage(ctx, "npm", "x", ""); return err },
	} {
		if fn() == nil {
			t.Errorf("%s on a closed database passed", name)
		}
	}
}
