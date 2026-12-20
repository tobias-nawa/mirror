// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenVerified(t *testing.T) {
	s, _ := newStore(t)
	d := mustWrite(t, s, []byte("0123456789"))
	f, err := s.Open(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if f.Size() != 10 || f.Digest() != d {
		t.Errorf("Size %d, Digest %v", f.Size(), f.Digest())
	}
	buf := make([]byte, 3)
	if _, err := f.ReadAt(buf, 4); err != nil || string(buf) != "456" {
		t.Errorf("ReadAt: %q, %v", buf, err)
	}
	if _, err := f.Seek(8, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(f); err != nil || string(got) != "89" {
		t.Errorf("Read after Seek: %q, %v", got, err)
	}
}

func TestOpenMissing(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Open(context.Background(), sum([]byte("never stored"))); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Open: %v, want fs.ErrNotExist", err)
	}
	if _, err := s.Open(context.Background(), Digest{}); !errors.Is(err, ErrInvalidDigest) {
		t.Fatalf("Open(zero): %v, want ErrInvalidDigest", err)
	}
}

func TestOpenCorrupted(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("original"))
	writeFile(t, diskPath(dir, AreaBlobs, d), "tampered")
	found := sum([]byte("tampered"))

	_, err := s.Open(context.Background(), d)
	var me *MismatchError
	if !errors.As(err, &me) || !errors.Is(err, ErrMismatch) {
		t.Fatalf("Open: %v, want *MismatchError", err)
	}
	if me.Want != d || me.Found != found || !me.Quarantined || me.Area != AreaBlobs {
		t.Fatalf("MismatchError: %+v", me)
	}
	if _, err := s.Open(context.Background(), d); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Open after the mismatch: %v, want fs.ErrNotExist", err)
	}
	if _, err := s.Open(context.Background(), found); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Open of the found digest reads quarantine: %v", err)
	}
	f, err := s.ExportQuarantined(context.Background(), found)
	if err != nil {
		t.Fatalf("ExportQuarantined: %v", err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(got) != "tampered" {
		t.Fatalf("export: %q, %v", got, err)
	}
}

func TestExportQuarantinedMismatch(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("malware"))
	if _, err := s.Quarantine(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	p := diskPath(dir, AreaQuarantine, d)
	writeFile(t, p, "changed")
	_, err := s.ExportQuarantined(context.Background(), d)
	var me *MismatchError
	if !errors.As(err, &me) || me.Quarantined || me.Area != AreaQuarantine {
		t.Fatalf("ExportQuarantined: %v", err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Errorf("quarantined file moved: %v", err)
	}
	if me.Error() == "" {
		t.Error("empty message")
	}
}

func TestOpenCanceled(t *testing.T) {
	s, _ := newStore(t)
	d := mustWrite(t, s, []byte("content"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Open(ctx, d); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open: %v, want context.Canceled", err)
	}
}

// TestOpenPlantedLink plants a link in place of a blob. The content behind each link has the right digest, so
// only the cage and the link check stop the read.
func TestOpenPlantedLink(t *testing.T) {
	data := []byte("secret outside the storage folder")
	d := sum(data)
	cases := []struct {
		name   string
		target func(dir, outside string) string
	}{
		{"absolute link out", func(_, outside string) string { return outside }},
		{"relative link out", func(dir, outside string) string {
			rel, _ := filepath.Rel(filepath.Dir(diskPath(dir, AreaBlobs, d)), outside)
			return rel
		}},
		{"link to quarantine", func(_, _ string) string {
			return filepath.Join("..", "..", "..", "quarantine", "sha256", d.String()[:2], d.String())
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, dir := newStore(t)
			outside := filepath.Join(t.TempDir(), "outside")
			writeFile(t, outside, string(data))
			if err := os.MkdirAll(filepath.Dir(diskPath(dir, AreaQuarantine, d)), 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, diskPath(dir, AreaQuarantine, d), string(data))
			symlinkOrSkip(t, c.target(dir, outside), diskPath(dir, AreaBlobs, d))
			if f, err := s.Open(context.Background(), d); err == nil {
				_ = f.Close()
				t.Fatal("Open followed a planted link")
			}
		})
	}
}

func TestOpenRootRefusesEscape(t *testing.T) {
	// The link check in openRegular comes first; this test shows the cage holds without it.
	s, dir := newStore(t)
	outside := filepath.Join(t.TempDir(), "outside")
	writeFile(t, outside, "x")
	symlinkOrSkip(t, outside, filepath.Join(dir, dirTmp, "escape"))
	if f, err := s.root.Open(filepath.Join(dirTmp, "escape")); err == nil {
		_ = f.Close()
		t.Fatal("os.Root followed a link out of the folder")
	}
}

// A hard link from outside the storage folder is refused on every system.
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
