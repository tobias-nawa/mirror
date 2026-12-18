// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// newStore opens a store in a new folder and closes it at the end of the test.
func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "storage")
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir
}

// sum returns the digest of data.
func sum(data []byte) Digest {
	h := sha256.Sum256(data)
	d, _ := DigestFromBytes(h[:])
	return d
}

// diskPath returns the real path of d in an area, for a test that changes the folder behind the store's back.
func diskPath(dir string, a Area, d Digest) string {
	base := dirBlobs
	if a == AreaQuarantine {
		base = dirQuarantine
	}
	return filepath.Join(dir, base, d.String()[:2], d.String())
}

// mustWrite stores data and returns its digest.
func mustWrite(t *testing.T, s *Store, data []byte) Digest {
	t.Helper()
	d, n, err := s.Write(bytes.NewReader(data), WriteOptions{MaxSize: 64 << 20, Expect: sum(data)})
	if err != nil || n != int64(len(data)) {
		t.Fatalf("Write: %d bytes, %v", n, err)
	}
	return d
}

// readAll opens d through the read path and returns its content.
func readAll(t *testing.T, s *Store, d Digest) ([]byte, error) {
	t.Helper()
	f, err := s.Open(context.Background(), d)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// tmpEntries returns the names in tmp/.
func tmpEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, dirTmp))
	if err != nil {
		t.Fatalf("read tmp: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// symlinkOrSkip plants a link, or skips the test where the account may not create one (Windows without the
// privilege).
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
}

// failingReader returns n bytes and then an error, like a connection that drops.
type failingReader struct {
	n   int
	err error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.n == 0 {
		return 0, r.err
	}
	k := min(len(p), r.n)
	for i := range k {
		p[i] = 'x'
	}
	r.n -= k
	return k, nil
}

// bytesReader returns a reader over data.
func bytesReader(data []byte) io.Reader {
	return bytes.NewReader(data)
}

var errDropped = errors.New("connection dropped")
