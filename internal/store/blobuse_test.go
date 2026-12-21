// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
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
