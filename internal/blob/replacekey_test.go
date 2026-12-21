// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// replaceKey runs a whole replacement with a new key file at keyPath, as the command does.
func replaceKey(t *testing.T, dir, keyPath string) (int, error) {
	t.Helper()
	r, err := OpenKeyReplacer(dir)
	if err != nil {
		return 0, err
	}
	defer func() { _ = r.Close() }()
	m, err := r.Replace(context.Background(), keyPath, "local:ops", time.Now())
	if err == nil {
		// The start logs the run and drops the record, so the next run is a new one.
		err = r.s.DropKeyReplacement()
	}
	return int(m.Removed), err
}

func TestReplaceKey(t *testing.T) {
	s, dir, old := newKeyStore(t)
	enc := []Digest{mustWriteEncrypted(t, s, testPlain(10)), mustWriteEncrypted(t, s, testPlain(chunkSize+1))}
	plain := mustWrite(t, s, []byte("public"))
	keyPath := refuseLocked(t, s, dir)
	first := mustReadKey(t, keyPath)
	if moved, err := replaceKey(t, dir, keyPath); err != nil || moved != len(enc) {
		t.Fatalf("replace: %d moved, %v", moved, err)
	}
	k := mustReadKey(t, keyPath)
	if bytes.Equal(keyID(k), keyID(first)) {
		t.Fatal("the key file was not replaced")
	}
	if _, err := OpenWithKey(dir, old); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("OpenWithKey with the old key: %v", err)
	}
	s2, err := OpenWithKey(dir, k)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range enc {
		assertGone(t, dir, d)
	}
	if got, err := readAll(t, s2, plain); err != nil || !bytes.Equal(got, []byte("public")) {
		t.Fatalf("plain blob: %v", err)
	}
	again := mustWriteEncrypted(t, s2, testPlain(5))
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	if moved, err := replaceKey(t, dir, keyPath); err != nil || moved != 1 {
		t.Fatalf("second replace: %d moved, %v", moved, err)
	}
	assertGone(t, dir, again)
	// The old ciphertext is deleted, not kept in quarantine: a leaked old key must not open a later copy.
	if n := countFiles(t, filepath.Join(dir, dirQuarantine)); n != 0 {
		t.Fatalf("quarantine holds %d files", n)
	}
}

// refuseLocked checks that a replacement is refused while s is open, closes s, and returns a key file with a first
// key.
func refuseLocked(t *testing.T, s *Store, dir string) string {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), KeyFileName)
	if _, err := replaceKey(t, dir, keyPath); !errors.Is(err, ErrLocked) {
		t.Fatalf("replace while the store is open: %v, want ErrLocked", err)
	}
	if _, err := os.Stat(keyPath); err == nil {
		t.Fatal("a refused replacement wrote a key file")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := CreateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	return keyPath
}

func mustReadKey(t *testing.T, path string) *Key {
	t.Helper()
	k, err := ReadKey(path)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// assertGone fails when the blob d is still under blobs/.
func assertGone(t *testing.T, dir string, d Digest) {
	t.Helper()
	if _, err := os.Stat(diskPath(dir, AreaBlobs, d)); err == nil {
		t.Fatalf("blob %s stayed", d)
	}
}

// countFiles returns the number of regular files below dir.
func countFiles(t *testing.T, dir string) int {
	t.Helper()
	files := 0
	err := filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() {
			files++
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestReplaceKeyFails(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	mustWriteEncrypted(t, s, testPlain(10))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	t.Run("no folder for the key", func(t *testing.T) {
		if _, err := replaceKey(t, dir, filepath.Join(t.TempDir(), "missing", KeyFileName)); err == nil {
			t.Fatal("replace without a folder for the key file")
		}
	})
	t.Run("canceled", func(t *testing.T) {
		r, err := OpenKeyReplacer(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := r.Replace(ctx, filepath.Join(t.TempDir(), KeyFileName), "local:ops", time.Now()); !errors.Is(err, context.Canceled) {
			t.Fatalf("Replace with a canceled context: %v", err)
		}
	})
	t.Run("not absolute", func(t *testing.T) {
		if _, err := OpenKeyReplacer("storage"); err == nil {
			t.Fatal("OpenKeyReplacer with a relative path")
		}
	})
}

func TestDiskSizes(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	for _, n := range []int{0, 1, chunkSize, 2*chunkSize + 3} {
		d := checkTempDiskSize(t, s, n)
		want := SealedSize(int64(n))
		if fi, err := os.Stat(diskPath(dir, AreaBlobs, d)); err != nil || fi.Size() != want {
			t.Fatalf("size %d: the file does not have %d bytes: %v", n, want, err)
		}
		f, err := s.Open(context.Background(), d)
		if err != nil || f.DiskSize() != want || f.Size() != int64(n) {
			t.Fatalf("size %d: File sizes %d, %v", n, f.DiskSize(), err)
		}
		_ = f.Close()
	}
	d := mustWrite(t, s, []byte("plain"))
	var got []Finding
	err := scrubWith(s, context.Background(), func(f Finding) error {
		if f.Digest == d {
			got = append(got, f)
		}
		return nil
	})
	if err != nil || len(got) != 1 || got[0].DiskSize != 5 || got[0].Size != 5 {
		t.Fatalf("scrub sizes: %+v, %v", got, err)
	}
	tmp, err := s.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tmp.Discard() }()
	if _, _, err := tmp.Fill(bytes.NewReader([]byte("abc")), 10); err != nil || tmp.DiskSize() != 3 {
		t.Fatalf("plain Temp.DiskSize: %d, %v", tmp.DiskSize(), err)
	}
}

// checkTempDiskSize writes n random bytes encrypted, checks the size of the temp file before and after Fill, and
// commits it.
func checkTempDiskSize(t *testing.T, s *Store, n int) Digest {
	t.Helper()
	tmp, err := s.CreateEncryptedTemp()
	if err != nil {
		t.Fatal(err)
	}
	if tmp.DiskSize() != 0 {
		t.Fatal("DiskSize before Fill")
	}
	d, _, err := tmp.Fill(bytes.NewReader(testPlain(n)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := tmp.DiskSize(), SealedSize(int64(n)); got != want {
		t.Fatalf("size %d: Temp.DiskSize %d, want %d", n, got, want)
	}
	if err := tmp.Commit(d); err != nil {
		t.Fatal(err)
	}
	return d
}
