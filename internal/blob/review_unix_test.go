// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package blob

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The scrub hashes a damaged blob slowly. Meanwhile the blob is evicted and a good copy is stored under the same
// name. The scrub must not move the good copy. Unix only: the test removes a file the scrub holds open.
func TestScrubKeepsBlobStoredDuringHash(t *testing.T) {
	s, dir := newStore(t)
	good := bytes.Repeat([]byte("g"), 4<<20)
	d := mustWrite(t, s, good)
	writeFile(t, diskPath(dir, AreaBlobs, d), string(bytes.Repeat([]byte("b"), 4<<20)))
	done := make(chan error, 1)
	var found []Finding
	go func() {
		// 4 MiB at 2 MiB per second take two seconds.
		done <- s.Scrub(context.Background(), ScrubOptions{Rate: 2 << 20, Visit: func(f Finding) error {
			found = append(found, f)
			return nil
		}})
	}()
	time.Sleep(200 * time.Millisecond)
	if err := s.Remove(d); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, s, good)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, err := readAll(t, s, d); err != nil || !bytes.Equal(got, good) {
		t.Fatalf("good copy after the scrub: %d bytes, %v; findings %+v", len(got), err, found)
	}
}

func TestHardLinkRefused(t *testing.T) {
	s, dir := newStore(t)
	data := []byte("linked")
	d := sum(data)
	outside := filepath.Join(t.TempDir(), "outside")
	writeFile(t, outside, string(data))
	p := diskPath(dir, AreaBlobs, d)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, p); err != nil {
		t.Skipf("no hard link here: %v", err)
	}
	if got, err := readAll(t, s, d); !errors.Is(err, ErrLayout) {
		t.Fatalf("Open of a hard link: %q, %v; want ErrLayout", got, err)
	}
}

func TestBlobWideModeRefused(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("mode"))
	if err := os.Chmod(diskPath(dir, AreaBlobs, d), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := readAll(t, s, d); !errors.Is(err, ErrPermissions) {
		t.Fatalf("Open of a blob with mode 0640: %v; want ErrPermissions", err)
	}
}

// A move of a file that was removed after its hash moves nothing. Unix only: the test removes a file it holds
// open.
func TestMoveOfRemovedBlob(t *testing.T) {
	s, dir := newStore(t)
	good := []byte("good content")
	d := mustWrite(t, s, good)
	writeFile(t, diskPath(dir, AreaBlobs, d), "bad content!")
	late, err := s.hashOpen(context.Background(), AreaBlobs, d, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = late.f.Close() }()
	if err := s.Remove(d); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, s, good)
	if _, err := s.Quarantine(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if err := s.moveToQuarantine(d, late); !errors.Is(err, errReplaced) {
		t.Fatalf("move of a removed file: %v, want errReplaced", err)
	}
}
