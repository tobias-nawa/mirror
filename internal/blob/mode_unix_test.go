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
