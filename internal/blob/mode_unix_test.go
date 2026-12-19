// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package blob

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestModes(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("mode"))
	for _, name := range append(layoutDirs, ".", filepath.Dir(diskPath("", AreaBlobs, d))) {
		if fi, err := os.Lstat(filepath.Join(dir, name)); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v %v", name, fi.Mode(), err)
		}
	}
	for _, name := range []string{markerName, diskPath("", AreaBlobs, d)} {
		if fi, err := os.Lstat(filepath.Join(dir, name)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, fi.Mode(), err)
		}
	}
}

func TestOpenRefusesWideMode(t *testing.T) {
	for _, name := range []string{".", markerName, "blobs", dirBlobs, dirTmp, dirQuarantine} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "storage")
			openClose(t, dir)
			mode := os.FileMode(0o750)
			if name == markerName {
				mode = 0o640
			}
			if err := os.Chmod(filepath.Join(dir, name), mode); err != nil {
				t.Fatal(err)
			}
			s, err := Open(dir)
			if !errors.Is(err, ErrPermissions) {
				if s != nil {
					_ = s.Close()
				}
				t.Fatalf("Open with mode %v on %s: %v, want ErrPermissions", mode, name, err)
			}
		})
	}
}

func TestScrubUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file with mode 0000")
	}
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("unreadable"))
	if err := os.Chmod(diskPath(dir, AreaBlobs, d), 0); err != nil {
		t.Fatal(err)
	}
	var got []Finding
	err := s.Scrub(t.Context(), ScrubOptions{Rate: 1 << 30, Visit: func(f Finding) error {
		got = append(got, f)
		return nil
	}})
	if err != nil || len(got) != 1 || got[0].Err == nil || got[0].OK() {
		t.Fatalf("Scrub: %v, %+v", err, got)
	}
}

// TestShardWideModeRefused opens a store whose shard folder gives rights to the group. A read of a blob in it and a
// write into it must be refused.
func TestShardWideModeRefused(t *testing.T) {
	s, dir := newStore(t)
	data := []byte("shard")
	d := mustWrite(t, s, data)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	shard := filepath.Dir(diskPath(dir, AreaBlobs, d))
	if err := os.Chmod(shard, 0o750); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if _, err := readAll(t, s, d); !errors.Is(err, ErrPermissions) {
		t.Fatalf("Open of a blob in a shard with mode 0750: %v; want ErrPermissions", err)
	}
	if err := os.Remove(diskPath(dir, AreaBlobs, d)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Write(bytesReader(data), WriteOptions{MaxSize: 64, Expect: d}); !errors.Is(err, ErrPermissions) {
		t.Fatalf("Write into a shard with mode 0750: %v; want ErrPermissions", err)
	}
	if _, err := os.Lstat(diskPath(dir, AreaBlobs, d)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Write stored the blob in a wide shard: %v", err)
	}
}

// TestShardCheckedOnce checks a shard folder at its first use only: a later change of its mode is not seen by the
// same store.
func TestShardCheckedOnce(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("once"))
	if err := os.Chmod(filepath.Dir(diskPath(dir, AreaBlobs, d)), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := readAll(t, s, d); err != nil {
		t.Fatalf("second use of a checked shard: %v", err)
	}
}
