// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestWrite(t *testing.T) {
	data := []byte("package bytes")
	cases := []struct {
		name    string
		r       io.Reader
		opts    WriteOptions
		wantErr error
	}{
		{"stored", bytesReader(data), WriteOptions{MaxSize: int64(len(data)), Expect: sum(data)}, nil},
		{"empty file", bytesReader(nil), WriteOptions{MaxSize: 1, Expect: sum(nil)}, nil},
		{"one byte over the limit", bytesReader(data), WriteOptions{MaxSize: int64(len(data)) - 1, Expect: sum(data)}, ErrTooLarge},
		{"limit zero", bytesReader(data), WriteOptions{MaxSize: 0, Expect: sum(data)}, errAny},
		{"other content", bytesReader(data), WriteOptions{MaxSize: 100, Expect: sum([]byte("other"))}, ErrDigest},
		{"no expected digest", bytesReader(data), WriteOptions{MaxSize: 100}, ErrDigest},
		{"reader fails midway", &failingReader{n: 5000, err: errDropped}, WriteOptions{MaxSize: 1 << 20, Expect: sum(data)}, errDropped},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, dir := newStore(t)
			d, _, err := s.Write(c.r, c.opts)
			if got := tmpEntries(t, dir); len(got) != 0 {
				t.Errorf("tmp after Write: %v", got)
			}
			if c.wantErr != nil {
				if err == nil || (c.wantErr != errAny && !errors.Is(err, c.wantErr)) {
					t.Fatalf("Write: %v, want %v", err, c.wantErr)
				}
				if _, err := os.Stat(diskPath(dir, AreaBlobs, sum(data))); err == nil {
					t.Fatal("a blob has the final name after a failed write")
				}
				return
			}
			if err != nil || d != c.opts.Expect {
				t.Fatalf("Write: %v, %v", d, err)
			}
			if fi, err := os.Stat(diskPath(dir, AreaBlobs, d)); err != nil || !fi.Mode().IsRegular() {
				t.Fatalf("blob file: %v", err)
			}
		})
	}
}

// errAny marks a case that must fail with an error that has no sentinel.
var errAny = errors.New("any error")

func TestWriteConcurrentSameContent(t *testing.T) {
	s, dir := newStore(t)
	data := bytes.Repeat([]byte("same content "), 10000)
	want := sum(data)
	var wg sync.WaitGroup
	errs := make([]error, 16)
	for i := range errs {
		wg.Go(func() {
			_, _, errs[i] = s.Write(bytesReader(data), WriteOptions{MaxSize: 1 << 20, Expect: want})
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("writer %d: %v", i, err)
		}
	}
	got, err := readAll(t, s, want)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read after concurrent writes: %d bytes, %v", len(got), err)
	}
	if got := tmpEntries(t, dir); len(got) != 0 {
		t.Errorf("tmp: %v", got)
	}
}

func TestWriteExistingBlob(t *testing.T) {
	s, dir := newStore(t)
	data := []byte("twice")
	mustWrite(t, s, data)
	d := mustWrite(t, s, data)
	if got := tmpEntries(t, dir); len(got) != 0 {
		t.Errorf("tmp: %v", got)
	}
	if got, err := readAll(t, s, d); err != nil || string(got) != "twice" {
		t.Fatalf("read: %q, %v", got, err)
	}
}

func TestWriteFolderInPlaceOfBlob(t *testing.T) {
	s, dir := newStore(t)
	data := []byte("blocked name")
	d := sum(data)
	if err := os.MkdirAll(diskPath(dir, AreaBlobs, d), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Write(bytesReader(data), WriteOptions{MaxSize: 100, Expect: d}); !errors.Is(err, ErrLayout) {
		t.Fatalf("Write: %v, want ErrLayout", err)
	}
	if got := tmpEntries(t, dir); len(got) != 0 {
		t.Errorf("tmp: %v", got)
	}
}

func TestTempSteps(t *testing.T) {
	s, dir := newStore(t)
	tmp, err := s.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tmp.Discard() }()
	if _, err := tmp.Reader(); !errors.Is(err, ErrTempState) {
		t.Errorf("Reader before Fill: %v", err)
	}
	if err := tmp.Commit(sum(nil)); !errors.Is(err, ErrTempState) {
		t.Errorf("Commit before Fill: %v", err)
	}
	d, n, err := tmp.Fill(strings.NewReader("archive bytes"), 100)
	if err != nil || n != 13 {
		t.Fatalf("Fill: %d, %v", n, err)
	}
	if _, _, err := tmp.Fill(strings.NewReader("again"), 100); !errors.Is(err, ErrTempState) {
		t.Errorf("second Fill: %v", err)
	}
	r, err := tmp.Reader()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(r); err != nil || string(got) != "archive bytes" {
		t.Errorf("Reader: %q, %v", got, err)
	}
	if err := tmp.Commit(d); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := tmp.Commit(d); !errors.Is(err, ErrTempState) {
		t.Errorf("second Commit: %v", err)
	}
	if got := tmpEntries(t, dir); len(got) != 0 {
		t.Errorf("tmp: %v", got)
	}
}

func TestTempCommitRefusesUnverified(t *testing.T) {
	for name, want := range map[string]Digest{"zero digest": {}, "other digest": sum([]byte("other"))} {
		t.Run(name, func(t *testing.T) {
			s, dir := newStore(t)
			tmp, err := s.CreateTemp()
			if err != nil {
				t.Fatal(err)
			}
			d, _, err := tmp.Fill(strings.NewReader("content"), 100)
			if err != nil {
				t.Fatal(err)
			}
			if err := tmp.Commit(want); !errors.Is(err, ErrDigest) {
				t.Fatalf("Commit: %v, want ErrDigest", err)
			}
			if _, err := os.Stat(diskPath(dir, AreaBlobs, d)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("blob after a refused Commit: %v", err)
			}
			if got := tmpEntries(t, dir); len(got) != 0 {
				t.Errorf("tmp: %v", got)
			}
		})
	}
}
