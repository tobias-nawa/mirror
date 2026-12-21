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
