// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

// testKey returns a random key. Keys are built at run time, so no test file holds one.
func testKey(t testing.TB) *Key {
	t.Helper()
	k := &Key{b: new([KeySize]byte)}
	_, _ = rand.Read(k.b[:])
	return k
}

// testPlain returns n bytes of random content.
func testPlain(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// sealBytes encrypts plain with k in the format of an encrypted blob.
func sealBytes(t testing.TB, k *Key, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := newSealWriter(&buf, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// checkSealed runs the stream check over sealed in pieces of step bytes.
func checkSealed(k *Key, sealed []byte, step int) (Digest, int64, error) {
	c := newSealCheck(k)
	for p := sealed; len(p) > 0; {
		m := min(step, len(p))
		c.write(p[:m])
		p = p[m:]
	}
	return c.finish()
}

// chunkAt returns the bounds of chunk i in a sealed file.
func chunkAt(sealed []byte, i int) (int, int) {
	start := headerSize + i*sealedChunk
	return start, min(start+sealedChunk, len(sealed))
}

// sizes are the content sizes every round trip covers: empty, one byte, and both sides of each chunk boundary.
var sizes = []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 2 * chunkSize, 3*chunkSize + 7}

func TestSealRoundTrip(t *testing.T) {
	k := testKey(t)
	for _, n := range sizes {
		plain := testPlain(n)
		sealed := sealBytes(t, k, plain)
		chunks := max(1, (n+chunkSize-1)/chunkSize)
		if want := headerSize + n + chunks*tagSize; len(sealed) != want {
			t.Fatalf("size %d: sealed %d bytes, want %d", n, len(sealed), want)
		}
		if n >= 16 && bytes.Contains(sealed, plain[:16]) {
			t.Fatalf("size %d: the sealed file holds plain bytes", n)
		}
		for _, step := range []int{1 << 20, 1000, sealedChunk, sealedChunk + 1} {
			d, size, err := checkSealed(k, sealed, step)
			if err != nil || d != sum(plain) || size != int64(n) {
				t.Fatalf("size %d, step %d: %s %d %v", n, step, d, size, err)
			}
		}
		r := newSealedReader(bytes.NewReader(sealed), mustAEAD(t, k, sealed), sealed[:headerSize], int64(n))
		got, err := io.ReadAll(io.NewSectionReader(r, 0, int64(n)))
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: read back %d bytes, %v", n, len(got), err)
		}
	}
}

// mustAEAD returns the cipher of the file sealed.
func mustAEAD(t testing.TB, k *Key, sealed []byte) cipher.AEAD {
	t.Helper()
	a, err := fileAEAD(k, sealed[len(sealMagic)+1:headerSize])
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSealSaltPerFile(t *testing.T) {
	k := testKey(t)
	plain := testPlain(100)
	a, b := sealBytes(t, k, plain), sealBytes(t, k, plain)
	if bytes.Equal(a[:headerSize], b[:headerSize]) || bytes.Equal(a[headerSize:], b[headerSize:]) {
		t.Fatal("two files of the same content share a salt or a ciphertext")
	}
}

func TestSealTampered(t *testing.T) {
	k := testKey(t)
	plain := testPlain(3*chunkSize + 7)
	sealed := sealBytes(t, k, plain)
	other := sealBytes(t, k, plain)
	cases := []struct {
		name   string
		change func([]byte) []byte
		want   error
	}{
		{"magic", flipAt(0), errSealFormat},
		{"version", flipAt(len(sealMagic)), errSealFormat},
		{"salt", flipAt(len(sealMagic) + 1), errUnsealed},
		{"first byte of chunk 0", flipAt(headerSize), errUnsealed},
		{"tag of chunk 1", flipAt(headerSize + 2*sealedChunk - 1), errUnsealed},
		{"last byte of the file", flipAt(len(sealed) - 1), errUnsealed},
		{"chunks 0 and 1 swapped", swapChunks(0, 1), errUnsealed},
		{"chunks 2 and 3 swapped", swapChunks(2, 3), errUnsealed},
		{"chunk 1 from another file", func(b []byte) []byte {
			s, e := chunkAt(b, 1)
			copy(b[s:e], other[s:e])
			return b
		}, errUnsealed},
		{"header of another file", func(b []byte) []byte {
			copy(b, other[:headerSize])
			return b
		}, errUnsealed},
		{"chunk 1 twice", func(b []byte) []byte {
			s, e := chunkAt(b, 1)
			return append(b[:e:e], append(append([]byte(nil), b[s:e]...), b[e:]...)...)
		}, errUnsealed},
		{"chunk 1 dropped", func(b []byte) []byte {
			s, e := chunkAt(b, 1)
			return append(b[:s:s], b[e:]...)
		}, errUnsealed},
		{"one byte appended", func(b []byte) []byte { return append(b, 0) }, errUnsealed},
		{"a full chunk appended", func(b []byte) []byte {
			s, e := chunkAt(b, 0)
			return append(b, b[s:e]...)
		}, errUnsealed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.change(bytes.Clone(sealed))
			if _, _, err := checkSealed(k, b, 1<<20); !errors.Is(err, tc.want) {
				t.Fatalf("check: %v, want %v", err, tc.want)
			}
		})
	}
}

func flipAt(i int) func([]byte) []byte {
	return func(b []byte) []byte {
		b[i] ^= 0x01
		return b
	}
}

func swapChunks(i, j int) func([]byte) []byte {
	return func(b []byte) []byte {
		si, ei := chunkAt(b, i)
		sj, ej := chunkAt(b, j)
		ci := bytes.Clone(b[si:ei])
		cj := bytes.Clone(b[sj:ej])
		out := append([]byte(nil), b[:si]...)
		out = append(out, cj...)
		out = append(out, b[ei:sj]...)
		out = append(out, ci...)
		return append(out, b[ej:]...)
	}
}

// TestSealCutEverywhere cuts files at every chunk boundary, inside the header, and inside a chunk. No cut opens:
// a cut at a boundary leaves a chunk sealed as not last in the place of the last one.
func TestSealCutEverywhere(t *testing.T) {
	k := testKey(t)
	for _, n := range sizes {
		sealed := sealBytes(t, k, testPlain(n))
		cuts := []int{0, 1, len(sealMagic) - 1, len(sealMagic), headerSize - 1, headerSize, len(sealed) - 1}
		for at := headerSize; at < len(sealed); at += sealedChunk {
			cuts = append(cuts, at, at+1, at+tagSize, at+sealedChunk-1)
		}
		for _, at := range cuts {
			if at < 0 || at >= len(sealed) {
				continue
			}
			if _, _, err := checkSealed(k, sealed[:at], 4096); err == nil {
				t.Fatalf("size %d: a cut at byte %d of %d opened", n, at, len(sealed))
			}
		}
	}
}

func TestSealWrongKey(t *testing.T) {
	sealed := sealBytes(t, testKey(t), testPlain(chunkSize+3))
	if _, _, err := checkSealed(testKey(t), sealed, 1<<20); !errors.Is(err, errUnsealed) {
		t.Fatalf("other key: %v, want errUnsealed", err)
	}
	if _, _, err := checkSealed(nil, sealed, 1<<20); !errors.Is(err, ErrNoKey) {
		t.Fatalf("no key: %v, want ErrNoKey", err)
	}
}

func TestSealEmptyLastChunkRefused(t *testing.T) {
	k := testKey(t)
	// A writer that seals a full chunk as not last and an empty last chunk after it: the content opens, but the
	// form is not the one the writer makes, so the check refuses it.
	sealed := sealBytes(t, k, testPlain(chunkSize))
	aead := mustAEAD(t, k, sealed)
	p := newChunkParams(sealed[:headerSize])
	plainChunk, err := func() ([]byte, error) {
		p.set(0, true)
		return aead.Open(nil, p.nonce[:], sealed[headerSize:], p.aad[:])
	}()
	if err != nil {
		t.Fatal(err)
	}
	p.set(0, false)
	b := aead.Seal(bytes.Clone(sealed[:headerSize]), p.nonce[:], plainChunk, p.aad[:])
	p.set(1, true)
	b = aead.Seal(b, p.nonce[:], nil, p.aad[:])
	if _, _, err := checkSealed(k, b, 1<<20); !errors.Is(err, errSealFormat) {
		t.Fatalf("check: %v, want errSealFormat", err)
	}
}

func TestSealNotEncrypted(t *testing.T) {
	k := testKey(t)
	for _, b := range [][]byte{nil, []byte("plain"), []byte(sealMagic[:10]), []byte("x" + sealMagic)} {
		c := newSealCheck(k)
		c.write(b)
		if _, _, err := c.finish(); !errors.Is(err, errSealFormat) || c.format() {
			t.Fatalf("%q: %v, format %v", b, err, c.format())
		}
	}
}

func TestSealChunkLimit(t *testing.T) {
	k := testKey(t)
	var buf bytes.Buffer
	w, err := newSealWriter(&buf, k)
	if err != nil {
		t.Fatal(err)
	}
	w.index = maxChunks
	if err := w.Close(); !errors.Is(err, errTooManyChunks) {
		t.Fatalf("writer past the limit: %v", err)
	}
	c := newSealCheck(k)
	c.write(sealBytes(t, k, nil))
	c.index = maxChunks
	if _, _, err := c.finish(); !errors.Is(err, errTooManyChunks) {
		t.Fatalf("check past the limit: %v", err)
	}
}

type failWriter struct{ n int }

func (w *failWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		return 0, errDropped
	}
	w.n -= len(p)
	return len(p), nil
}

func TestSealWriterErrors(t *testing.T) {
	k := testKey(t)
	if _, err := newSealWriter(&failWriter{n: 0}, k); !errors.Is(err, errDropped) {
		t.Fatalf("header write: %v", err)
	}
	w, err := newSealWriter(&failWriter{n: headerSize}, k)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := w.Write(testPlain(chunkSize + 1)); !errors.Is(err, errDropped) || n != chunkSize {
		t.Fatalf("chunk write: %d, %v", n, err)
	}
	if err := w.Close(); !errors.Is(err, errDropped) {
		t.Fatalf("Close after a failed write: %v", err)
	}
	w, err = newSealWriter(&failWriter{n: headerSize}, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); !errors.Is(err, errDropped) {
		t.Fatalf("Close with a failing disk: %v", err)
	}
	w, err = newSealWriter(io.Discard, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); !errors.Is(err, errSealDone) {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := w.Write([]byte("x")); !errors.Is(err, errSealDone) {
		t.Fatalf("Write after Close: %v", err)
	}
}

func TestSealedReader(t *testing.T) {
	k := testKey(t)
	plain := testPlain(3*chunkSize + 7)
	sealed := sealBytes(t, k, plain)
	newReader := func(b []byte) *sealedReader {
		return newSealedReader(bytes.NewReader(b), mustAEAD(t, k, sealed), sealed[:headerSize], int64(len(plain)))
	}
	r := newReader(sealed)
	for _, c := range []struct{ off, n int }{
		{0, 10}, {chunkSize - 3, 6}, {chunkSize, chunkSize}, {10, 3*chunkSize - 3}, {len(plain) - 1, 1},
	} {
		p := make([]byte, c.n)
		if n, err := r.ReadAt(p, int64(c.off)); n != c.n || err != nil || !bytes.Equal(p, plain[c.off:c.off+c.n]) {
			t.Fatalf("ReadAt(%d, %d): %d, %v", c.off, c.n, n, err)
		}
	}
	p := make([]byte, 10)
	if n, err := r.ReadAt(p, int64(len(plain)-3)); n != 3 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt past the end: %d, %v", n, err)
	}
	if _, err := r.ReadAt(p, -1); err == nil {
		t.Fatal("ReadAt at a negative offset")
	}
	changed := bytes.Clone(sealed)
	changed[headerSize+sealedChunk+5] ^= 1
	if _, err := newReader(changed).ReadAt(p, chunkSize); !errors.Is(err, errSealChanged) {
		t.Fatalf("changed chunk: %v", err)
	}
	if _, err := newReader(sealed[:len(sealed)-1]).ReadAt(p, int64(len(plain)-3)); !errors.Is(err, errSealChanged) {
		t.Fatalf("cut file: %v", err)
	}
}
