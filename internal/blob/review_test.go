// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// A link in place of a shard folder under blobs/ that points to the same shard in quarantine must not serve the
// quarantined file.
func TestShardLinkToQuarantineRefused(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("malware"))
	if _, err := s.Quarantine(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	shard := filepath.Dir(diskPath(dir, AreaBlobs, d))
	if err := os.RemoveAll(shard); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, filepath.Join("..", "..", "quarantine", "sha256", d.String()[:2]), shard)
	if got, err := readAll(t, s, d); !errors.Is(err, ErrLayout) {
		t.Fatalf("Open through a linked shard: %q, %v; want ErrLayout", got, err)
	}
	if err := s.Remove(d); !errors.Is(err, ErrLayout) {
		t.Fatalf("Remove through a linked shard: %v; want ErrLayout", err)
	}
	if _, err := os.Stat(diskPath(dir, AreaQuarantine, d)); err != nil {
		t.Fatalf("quarantined file: %v", err)
	}
}

// Two readers find the same damaged blob. The first moves it to quarantine and the caller stores a good copy; the
// second, which hashed the old file, must leave the good copy alone.
func TestStaleMismatchKeepsNewBlob(t *testing.T) {
	s, dir := newStore(t)
	good := []byte("good content")
	d := mustWrite(t, s, good)
	writeFile(t, diskPath(dir, AreaBlobs, d), "bad content!")
	late, err := s.hashOpen(context.Background(), AreaBlobs, d, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = late.f.Close() }()
	if _, err := readAll(t, s, d); !errors.Is(err, ErrMismatch) {
		t.Fatalf("first reader: %v", err)
	}
	mustWrite(t, s, good)
	if err := s.mismatch(AreaBlobs, d, late); !errors.Is(err, errReplaced) {
		t.Fatalf("second reader: %v, want errReplaced", err)
	}
	if got, err := readAll(t, s, d); err != nil || !bytes.Equal(got, good) {
		t.Fatalf("good copy after the second reader: %q, %v", got, err)
	}
}

func TestFillMaxInt64(t *testing.T) {
	s, _ := newStore(t)
	tmp, err := s.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tmp.Discard() }()
	d, n, err := tmp.Fill(bytes.NewReader([]byte("hello")), math.MaxInt64)
	if err != nil || n != 5 || d != sum([]byte("hello")) {
		t.Fatalf("Fill with limit MaxInt64: %d bytes, %v", n, err)
	}
}

func TestDigestLocks(t *testing.T) {
	var l digestLocks
	a, b := sum([]byte("a")), sum([]byte("b"))
	unlock := l.lock(b, a, b)
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.lock(a)()
	}()
	unlock()
	<-done
	if len(l.m) != 0 {
		t.Fatalf("locks left: %d", len(l.m))
	}
}
