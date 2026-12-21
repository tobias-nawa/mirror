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
)

// readOnlyShard makes the shard folder of d in an area read-only for the rest of the test, so a remove or a rename
// in it fails. A root account ignores the mode, so the test skips there.
func readOnlyShard(t *testing.T, dir string, a Area, d Digest) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores folder modes")
	}
	p := filepath.Dir(diskPath(dir, a, d))
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o700) })
}

func TestReadOnlyShardErrors(t *testing.T) {
	t.Run("remove", func(t *testing.T) {
		s, dir := newStore(t)
		d := mustWrite(t, s, []byte("remove me"))
		readOnlyShard(t, dir, AreaBlobs, d)
		if err := s.Remove(d); err == nil {
			t.Fatal("Remove in a read-only folder")
		}
	})
	t.Run("move to quarantine", func(t *testing.T) {
		s, dir := newStore(t)
		d := mustWrite(t, s, []byte("quarantine me"))
		readOnlyShard(t, dir, AreaBlobs, d)
		if _, err := s.Quarantine(context.Background(), d); err == nil {
			t.Fatal("Quarantine out of a read-only folder")
		}
	})
	t.Run("quarantine holds the file already", func(t *testing.T) {
		s, dir := newStore(t)
		data := []byte("twice")
		d := mustWrite(t, s, data)
		if _, err := s.Quarantine(context.Background(), d); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, s, data)
		readOnlyShard(t, dir, AreaBlobs, d)
		if _, err := s.Quarantine(context.Background(), d); err == nil {
			t.Fatal("Quarantine removed a blob from a read-only folder")
		}
	})
	t.Run("store", func(t *testing.T) {
		s, dir := newStore(t)
		data := []byte("store me")
		readOnlyShard(t, dir, AreaBlobs, sum(data))
		_, _, err := s.Write(bytes.NewReader(data), WriteOptions{MaxSize: 100, Expect: sum(data)})
		if err == nil {
			t.Fatal("Write into a read-only folder")
		}
		if names := tmpEntries(t, dir); len(names) != 0 {
			t.Fatalf("temp files left: %v", names)
		}
	})
}

func TestKeyIDOpenToOthers(t *testing.T) {
	s, dir, k := newKeyStore(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, keyIDName), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithKey(dir, k); !errors.Is(err, ErrPermissions) {
		t.Fatalf("OpenWithKey: %v, want ErrPermissions", err)
	}
}

// chmodOrSkip sets the mode of p for the rest of the test and puts 0700 back at the end.
func chmodOrSkip(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores modes")
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o700) })
}

func TestReadOnlyAreas(t *testing.T) {
	t.Run("tmp refuses a temp file", func(t *testing.T) {
		s, dir := newStore(t)
		chmodOrSkip(t, filepath.Join(dir, dirTmp), 0o500)
		if _, err := s.CreateTemp(); err == nil {
			t.Fatal("CreateTemp in a read-only tmp/")
		}
	})
	t.Run("blobs refuses a new shard", func(t *testing.T) {
		s, dir := newStore(t)
		chmodOrSkip(t, filepath.Join(dir, dirBlobs), 0o500)
		data := []byte("no shard")
		if _, _, err := s.Write(bytes.NewReader(data), WriteOptions{MaxSize: 100, Expect: sum(data)}); err == nil {
			t.Fatal("Write without a shard folder")
		}
	})
	t.Run("shard cannot be read", func(t *testing.T) {
		s, dir := newStore(t)
		d := mustWrite(t, s, []byte("hidden"))
		chmodOrSkip(t, filepath.Dir(diskPath(dir, AreaBlobs, d)), 0)
		if _, err := s.Open(context.Background(), d); err == nil {
			t.Fatal("Open in a shard folder that cannot be read")
		}
	})
	t.Run("key file cannot be read", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), KeyFileName)
		if err := CreateKey(p); err != nil {
			t.Fatal(err)
		}
		chmodOrSkip(t, p, 0)
		if _, err := ReadKey(p); err == nil {
			t.Fatal("ReadKey of a file that cannot be read")
		}
	})
	t.Run("blobs folder moved during a scrub", func(t *testing.T) {
		s, dir := newStore(t)
		mustWrite(t, s, []byte("moved"))
		if err := os.Rename(filepath.Join(dir, dirBlobs), filepath.Join(dir, "blobs", "moved")); err != nil {
			t.Fatal(err)
		}
		if err := scrubWith(s, context.Background(), func(Finding) error { return nil }); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Scrub: %v", err)
		}
	})
}

func TestKeyIDWriteFails(t *testing.T) {
	for _, tc := range []struct {
		name   string
		folder func(dir string) string
	}{
		{"tmp is read-only", func(dir string) string { return filepath.Join(dir, dirTmp) }},
		{"storage folder is read-only", func(dir string) string { return dir }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "storage")
			openClose(t, dir)
			chmodOrSkip(t, tc.folder(dir), 0o500)
			if _, err := OpenWithKey(dir, testKey(t)); err == nil {
				t.Fatal("OpenWithKey wrote no key id and started")
			}
			if _, err := os.Stat(filepath.Join(dir, keyIDName)); err == nil {
				t.Fatal("a key id was written")
			}
		})
	}
}

func TestCleanTmpFails(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "storage")
	openClose(t, dir)
	sub := filepath.Join(dir, dirTmp, "leftover")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(sub, "x"), "x")
	chmodOrSkip(t, sub, 0o500)
	if _, err := Open(dir); err == nil {
		t.Fatal("Open with a temp entry it cannot remove")
	}
}
