// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newKeyStore opens a store with a new key in a new folder and closes it at the end of the test.
func newKeyStore(t *testing.T) (*Store, string, *Key) {
	t.Helper()
	k := testKey(t)
	dir := filepath.Join(t.TempDir(), "storage")
	s, err := OpenWithKey(dir, k)
	if err != nil {
		t.Fatalf("OpenWithKey: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir, k
}

// mustWriteEncrypted stores data encrypted and returns its digest.
func mustWriteEncrypted(t *testing.T, s *Store, data []byte) Digest {
	t.Helper()
	d, n, err := s.Write(bytes.NewReader(data), WriteOptions{MaxSize: 64 << 20, Expect: sum(data), Encrypt: true})
	if err != nil || n != int64(len(data)) {
		t.Fatalf("Write: %d bytes, %v", n, err)
	}
	return d
}

func TestEncryptedRoundTrip(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	for _, n := range []int{0, 1, chunkSize, 5*readBuf + 3} {
		plain := testPlain(n)
		d := mustWriteEncrypted(t, s, plain)
		disk, err := os.ReadFile(diskPath(dir, AreaBlobs, d))
		if err != nil || !bytes.HasPrefix(disk, []byte(sealMagic)) {
			t.Fatalf("size %d: the stored file is not encrypted: %v", n, err)
		}
		if n >= 32 && bytes.Contains(disk, plain[:32]) {
			t.Fatalf("size %d: the stored file holds plain bytes", n)
		}
		got, err := readAll(t, s, d)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: read %d bytes, %v", n, len(got), err)
		}
		f, err := s.Open(context.Background(), d)
		if err != nil {
			t.Fatal(err)
		}
		if f.Size() != int64(n) || f.Digest() != d {
			t.Fatalf("size %d: File has size %d", n, f.Size())
		}
		if n > 10 {
			p := make([]byte, 5)
			if _, err := f.ReadAt(p, int64(n-7)); err != nil || !bytes.Equal(p, plain[n-7:n-2]) {
				t.Fatalf("size %d: range read: %v", n, err)
			}
		}
		_ = f.Close()
	}
}

// TestEncryptedLarge stores a file of many chunks and reads it through the read path and the scrub.
func TestEncryptedLarge(t *testing.T) {
	s, _, _ := newKeyStore(t)
	plain := testPlain(32<<20 + 5)
	d := mustWriteEncrypted(t, s, plain)
	f, err := s.Open(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if n, err := io.Copy(h, f); err != nil || n != int64(len(plain)) || !bytes.Equal(h.Sum(nil), d.Bytes()) {
		t.Fatalf("read %d bytes, %v", n, err)
	}
	var got []Finding
	err = s.Scrub(context.Background(), ScrubOptions{Rate: 1 << 40, Visit: func(f Finding) error {
		got = append(got, f)
		return nil
	}})
	if err != nil || len(got) != 1 || !got[0].OK() || got[0].Size != int64(len(plain)) {
		t.Fatalf("scrub: %+v, %v", got, err)
	}
}

func TestEncryptedTamperedOnDisk(t *testing.T) {
	plain := testPlain(2*chunkSize + 9)
	cases := []struct {
		name   string
		change func([]byte) []byte
	}{
		{"changed byte", flipAt(headerSize + chunkSize + 3)},
		{"cut at a chunk boundary", func(b []byte) []byte { return b[:headerSize+2*sealedChunk] }},
		{"reordered chunks", swapChunks(0, 1)},
		{"one byte appended", func(b []byte) []byte { return append(b, 1) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, dir, _ := newKeyStore(t)
			d := mustWriteEncrypted(t, s, plain)
			p := diskPath(dir, AreaBlobs, d)
			disk, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			bad := tc.change(disk)
			if err := os.WriteFile(p, bad, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = s.Open(context.Background(), d)
			var me *MismatchError
			if !errors.As(err, &me) || !me.KeyFailed || !me.Quarantined || me.Found != sum(bad) {
				t.Fatalf("Open: %v", err)
			}
			if _, err := s.Open(context.Background(), d); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("Open after the mismatch: %v", err)
			}
			// The damaged file is in quarantine under the hash of its bytes, and the scrub accepts it there.
			f, err := s.ExportQuarantined(context.Background(), me.Found)
			if err != nil {
				t.Fatalf("ExportQuarantined: %v", err)
			}
			_ = f.Close()
		})
	}
}

// TestEncryptedWrongKey starts a store with another key and with no key: both refuse to start, and the blob stays.
func TestEncryptedWrongKey(t *testing.T) {
	s, dir, k := newKeyStore(t)
	d := mustWriteEncrypted(t, s, testPlain(chunkSize+1))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithKey(dir, testKey(t)); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("OpenWithKey with another key: %v, want ErrWrongKey", err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Open without a key: %v, want ErrNoKey", err)
	}
	assertInBlobs(t, dir, d)
	s2, err := OpenWithKey(dir, k)
	if err != nil {
		t.Fatalf("OpenWithKey with the right key: %v", err)
	}
	defer func() { _ = s2.Close() }()
	if _, err := readAll(t, s2, d); err != nil {
		t.Fatalf("read with the right key: %v", err)
	}
}

// assertInBlobs fails unless d is still under blobs/ and quarantine is empty.
func assertInBlobs(t *testing.T, dir string, d Digest) {
	t.Helper()
	if _, err := os.Stat(diskPath(dir, AreaBlobs, d)); err != nil {
		t.Fatalf("the blob moved: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, dirQuarantine))
	if err != nil || len(entries) != 0 {
		t.Fatalf("quarantine holds %d entries, %v", len(entries), err)
	}
}

// TestEncryptedFaultsMoveNothing reads an encrypted blob where the key id is gone and the store has no key, and
// where AES-GCM cannot run. The read and the scrub fail with a plain error, and nothing goes to quarantine.
func TestEncryptedFaultsMoveNothing(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	d := mustWriteEncrypted(t, s, testPlain(100))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, keyIDName)); err != nil {
		t.Fatal(err)
	}
	noKey, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = noKey.Close() }()
	ks, _, _ := newKeyStore(t)
	dk := mustWriteEncrypted(t, ks, testPlain(100))
	saved := newGCM
	newGCM = func(cipher.Block) (cipher.AEAD, error) { return nil, errors.New("FIPS 140-only mode") }
	t.Cleanup(func() { newGCM = saved })
	for _, c := range []struct {
		name string
		s    *Store
		d    Digest
		want error
	}{{"no key", noKey, d, ErrNoKey}, {"no cipher", ks, dk, errCipher}} {
		_, err := c.s.Open(context.Background(), c.d)
		if !errors.Is(err, c.want) || errors.Is(err, ErrMismatch) {
			t.Fatalf("%s: Open: %v", c.name, err)
		}
		var got []Finding
		err = c.s.Scrub(context.Background(), ScrubOptions{Rate: 1 << 40, Visit: func(f Finding) error {
			got = append(got, f)
			return nil
		}})
		if err != nil || len(got) != 1 || !errors.Is(got[0].Err, c.want) || got[0].Quarantined {
			t.Fatalf("%s: scrub: %+v, %v", c.name, got, err)
		}
	}
	assertInBlobs(t, dir, d)
}

// TestOpenWithKeyNoCipher refuses to start when AES-GCM cannot run, and touches no folder.
func TestOpenWithKeyNoCipher(t *testing.T) {
	saved := newGCM
	newGCM = func(cipher.Block) (cipher.AEAD, error) { return nil, errors.New("FIPS 140-only mode") }
	t.Cleanup(func() { newGCM = saved })
	dir := filepath.Join(t.TempDir(), "storage")
	if _, err := OpenWithKey(dir, testKey(t)); !errors.Is(err, errCipher) {
		t.Fatalf("OpenWithKey: %v, want errCipher", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the storage folder was created: %v", err)
	}
}

func TestEncryptedNoKey(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.CreateEncryptedTemp(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("CreateEncryptedTemp: %v", err)
	}
	data := []byte("x")
	opts := WriteOptions{MaxSize: 10, Expect: sum(data), Encrypt: true}
	if _, _, err := s.Write(bytes.NewReader(data), opts); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Write: %v", err)
	}
	if _, err := OpenWithKey(filepath.Join(t.TempDir(), "s"), nil); !errors.Is(err, ErrNoKey) {
		t.Fatalf("OpenWithKey without a key: %v", err)
	}
}

// TestPlainFileWithMagic stores a public file that starts like an encrypted blob. It does not open as one, and its
// bytes match its name, so it is served as it is.
func TestPlainFileWithMagic(t *testing.T) {
	s, _, k := newKeyStore(t)
	for _, data := range [][]byte{
		append([]byte(sealMagic), testPlain(100)...),
		sealBytes(t, testKey(t), []byte("sealed under another key")),
		sealBytes(t, k, []byte("sealed under this key, stored as plain bytes")),
	} {
		d := mustWrite(t, s, data)
		got, err := readAll(t, s, d)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		// The last one opens with the key, and its plain content does not have the name: it is never served.
		if !bytes.Equal(got, data) {
			t.Fatalf("read %q", got)
		}
	}
}

func TestEncryptedTempReader(t *testing.T) {
	s, _, _ := newKeyStore(t)
	plain := testPlain(chunkSize + 100)
	tmp, err := s.CreateEncryptedTemp()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tmp.Discard() }()
	d, _, err := tmp.Fill(bytes.NewReader(plain), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	r, err := tmp.Reader()
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Reader: %d bytes, %v", len(got), err)
	}
	if err := tmp.Commit(d); err != nil {
		t.Fatal(err)
	}
	if got, err := readAll(t, s, d); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("read after Commit: %v", err)
	}
}

func TestEncryptedFillErrors(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	data := testPlain(100)
	opts := WriteOptions{MaxSize: 99, Expect: sum(data), Encrypt: true}
	if _, _, err := s.Write(bytes.NewReader(data), opts); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Write over the limit: %v", err)
	}
	if _, _, err := s.Write(&failingReader{n: chunkSize + 1, err: errDropped},
		WriteOptions{MaxSize: 1 << 20, Expect: sum(data), Encrypt: true}); !errors.Is(err, errDropped) {
		t.Fatalf("Write of a dropped download: %v", err)
	}
	if names := tmpEntries(t, dir); len(names) != 0 {
		t.Fatalf("temp files left: %v", names)
	}
}

// TestEncryptedChangedAfterCheck changes a chunk after the check passed: the read fails and serves nothing of it.
func TestEncryptedChangedAfterCheck(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	plain := testPlain(2 * chunkSize)
	d := mustWriteEncrypted(t, s, plain)
	f, err := s.Open(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	w, err := os.OpenFile(diskPath(dir, AreaBlobs, d), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.WriteAt([]byte{0xff, 0xff}, int64(headerSize+sealedChunk+10))
	if err = errors.Join(err, w.Close()); err != nil {
		t.Fatal(err)
	}
	p := make([]byte, 100)
	if _, err := f.ReadAt(p, 0); err != nil {
		t.Fatalf("read of the unchanged chunk: %v", err)
	}
	if n, err := f.ReadAt(p, chunkSize); !errors.Is(err, errSealChanged) || n != 0 {
		t.Fatalf("read of the changed chunk: %d, %v", n, err)
	}
}

func TestEncryptedQuarantine(t *testing.T) {
	s, _, _ := newKeyStore(t)
	plain := testPlain(1000)
	d := mustWriteEncrypted(t, s, plain)
	found, err := s.Quarantine(context.Background(), d)
	if err != nil || found != d {
		t.Fatalf("Quarantine: %s, %v", found, err)
	}
	f, err := s.ExportQuarantined(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("export: %v", err)
	}
}

func TestEncryptedMismatchText(t *testing.T) {
	e := &MismatchError{Area: AreaBlobs, Want: sum([]byte("a")), Found: sum([]byte("b")), KeyFailed: true}
	if !strings.Contains(e.Error(), "does not open with the key of this store") {
		t.Fatalf("text: %s", e.Error())
	}
}

func TestEncryptedFillCloseFails(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	tmp, err := s.CreateEncryptedTemp()
	if err != nil {
		t.Fatal(err)
	}
	tmp.seal.index = maxChunks
	if _, _, err := tmp.Fill(bytes.NewReader([]byte("x")), 10); !errors.Is(err, errTooManyChunks) {
		t.Fatalf("Fill: %v", err)
	}
	if names := tmpEntries(t, dir); len(names) != 0 {
		t.Fatalf("temp files left: %v", names)
	}
}

func TestEncryptedTempWithoutTmp(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	if err := os.RemoveAll(filepath.Join(dir, dirTmp)); err != nil {
		t.Skipf("cannot remove tmp/ while the store holds it: %v", err)
	}
	if _, err := s.CreateEncryptedTemp(); err == nil {
		t.Fatal("CreateEncryptedTemp without tmp/")
	}
}

func TestScanFileReadError(t *testing.T) {
	_, err := scanFile(context.Background(), &failingReader{n: 10, err: errDropped}, testKey(t), nil)
	if !errors.Is(err, errDropped) {
		t.Fatalf("scanFile: %v", err)
	}
}

func TestPathless(t *testing.T) {
	if err := pathless(errDropped); err != errDropped {
		t.Fatalf("pathless: %v", err)
	}
	_, err := os.Open(filepath.Join(t.TempDir(), "missing"))
	if err := pathless(err); !errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "missing") {
		t.Fatalf("pathless: %v", err)
	}
}

func TestEncryptedTempNoCipher(t *testing.T) {
	s, dir, _ := newKeyStore(t)
	saved := newGCM
	newGCM = func(cipher.Block) (cipher.AEAD, error) { return nil, errors.New("FIPS 140-only mode") }
	t.Cleanup(func() { newGCM = saved })
	if _, err := s.CreateEncryptedTemp(); !errors.Is(err, errCipher) {
		t.Fatalf("CreateEncryptedTemp: %v", err)
	}
	if names := tmpEntries(t, dir); len(names) != 0 {
		t.Fatalf("temp files left: %v", names)
	}
}

func TestQuarantineFolderInPlace(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("blocked quarantine"))
	if err := os.MkdirAll(diskPath(dir, AreaQuarantine, d), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Quarantine(context.Background(), d); !errors.Is(err, ErrLayout) {
		t.Fatalf("Quarantine: %v, want ErrLayout", err)
	}
}
