// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenCreatesLayout(t *testing.T) {
	s, dir := newStore(t)
	for _, d := range layoutDirs {
		fi, err := os.Lstat(filepath.Join(dir, d))
		if err != nil || !fi.IsDir() {
			t.Errorf("%s: %v", d, err)
		}
	}
	// Windows denies every other open of the marker while the store holds it.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, markerName))
	if err != nil || string(got) != string(layoutVersion) {
		t.Errorf("marker: %q, %v", got, err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenSecondRefused(t *testing.T) {
	_, dir := newStore(t)
	s2, err := Open(dir)
	if !errors.Is(err, ErrLocked) {
		if s2 != nil {
			_ = s2.Close()
		}
		t.Fatalf("second Open: %v, want ErrLocked", err)
	}
}

func TestOpenRefused(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string) string
		want  error
	}{
		{"relative path", func(_ *testing.T, _ string) string { return filepath.Join("work", "storage") }, nil},
		{"parent missing", func(_ *testing.T, dir string) string { return filepath.Join(dir, "a", "b") }, nil},
		{"path is a file", func(t *testing.T, dir string) string {
			p := filepath.Join(dir, "file")
			writeFile(t, p, "x")
			return p
		}, nil},
		{"unknown marker", func(t *testing.T, dir string) string {
			writeFile(t, filepath.Join(dir, markerName), "2\n")
			return dir
		}, ErrLayout},
		{"empty marker in a used folder", func(t *testing.T, dir string) string {
			writeFile(t, filepath.Join(dir, markerName), "")
			writeFile(t, filepath.Join(dir, "other"), "x")
			return dir
		}, ErrLayout},
		{"folder without marker", func(t *testing.T, dir string) string {
			writeFile(t, filepath.Join(dir, "data"), "x")
			return dir
		}, ErrLayout},
		{"unknown entry", func(t *testing.T, dir string) string {
			openClose(t, dir)
			writeFile(t, filepath.Join(dir, "notes.txt"), "x")
			return dir
		}, ErrLayout},
		{"file in place of a folder", func(t *testing.T, dir string) string {
			writeFile(t, filepath.Join(dir, markerName), string(layoutVersion))
			writeFile(t, filepath.Join(dir, dirTmp), "x")
			return dir
		}, ErrLayout},
		{"marker is a folder", func(t *testing.T, dir string) string {
			if err := os.Mkdir(filepath.Join(dir, markerName), 0o700); err != nil {
				t.Fatal(err)
			}
			return dir
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), "storage")
			if err := os.Mkdir(base, 0o700); err != nil {
				t.Fatal(err)
			}
			s, err := Open(c.setup(t, base))
			if err == nil {
				_ = s.Close()
				t.Fatal("Open: no error")
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("Open: %v, want %v", err, c.want)
			}
		})
	}
}

func TestOpenMarkerLink(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "storage")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "target"), "")
	symlinkOrSkip(t, "target", filepath.Join(dir, markerName))
	s, err := Open(dir)
	if err == nil {
		_ = s.Close()
		t.Fatal("Open with a linked marker: no error")
	}
}

func TestOpenCleansTmp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "storage")
	openClose(t, dir)
	outside := filepath.Join(t.TempDir(), "outside")
	writeFile(t, outside, "keep")
	writeFile(t, filepath.Join(dir, dirTmp, "partial"), "half a download")
	if err := os.MkdirAll(filepath.Join(dir, dirTmp, "folder", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := tmpEntries(t, dir); len(got) != 0 {
		t.Errorf("tmp after Open: %v", got)
	}
	_ = s.Close()

	symlinkOrSkip(t, outside, filepath.Join(dir, dirTmp, "link"))
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if got := tmpEntries(t, dir); len(got) != 0 {
		t.Errorf("tmp after Open: %v", got)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "keep" {
		t.Errorf("link target: %q, %v", got, err)
	}
}

func TestShardLinkRefused(t *testing.T) {
	s, dir := newStore(t)
	data := []byte("content")
	d := sum(data)
	outside := t.TempDir()
	symlinkOrSkip(t, outside, filepath.Join(dir, dirBlobs, d.String()[:2]))
	if _, _, err := s.Write(bytesReader(data), WriteOptions{MaxSize: 100, Expect: d}); !errors.Is(err, ErrLayout) {
		t.Fatalf("Write through a linked folder: %v, want ErrLayout", err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("files outside the folder: %v", entries)
	}
	if got := tmpEntries(t, dir); len(got) != 0 {
		t.Errorf("tmp: %v", got)
	}
}

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func openClose(t *testing.T, dir string) {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}
