// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"testing"
)

// fuzzKey is fixed, so seeds and found inputs stay valid between runs. It is built at run time.
func fuzzKey() *Key {
	b := sha256.Sum256([]byte("blob fuzz key"))
	return &Key{b: &b}
}

// maxFuzzInput caps an input at 4 KiB. The fuzzer minimizes every input that finds new code, and an input of a full
// 64 KiB chunk takes it most of a minute, so it would stop fuzzing. The rules between chunks (order, cut at a
// boundary, last-chunk flag) have table tests with files of up to 4 chunks.
const maxFuzzInput = 4 << 10

// FuzzSealCheck reads hostile bytes as a stored file. A file opens only in the exact form the writer makes, the
// result does not depend on how the bytes arrive, and what opens reads back as content with the digest found.
func FuzzSealCheck(f *testing.F) {
	k := fuzzKey()
	for _, n := range []int{0, 1, 100, 2000} {
		f.Add(uint16(1000), sealBytes(f, k, bytes.Repeat([]byte{'a'}, n)))
	}
	f.Add(uint16(1), []byte(sealMagic))
	f.Add(uint16(7), []byte("plain content"))
	f.Fuzz(func(t *testing.T, step uint16, data []byte) {
		if len(data) > maxFuzzInput {
			return
		}
		d, n, err := checkSealed(k, data, len(data)+1)
		d2, n2, err2 := checkSealed(k, data, int(step)+1)
		if (err == nil) != (err2 == nil) || d != d2 || n != n2 {
			t.Fatalf("the result depends on the read size: %v, %v", err, err2)
		}
		h, serr := scanFile(context.Background(), bytes.NewReader(data), k, nil)
		if serr != nil {
			t.Fatalf("scanFile: %v", serr)
		}
		if err != nil {
			if h.aead != nil || h.found != sum(data) {
				t.Fatalf("a file that does not open is described as encrypted: %v", err)
			}
			return
		}
		chunks := max(1, (n+chunkSize-1)/chunkSize)
		if int64(len(data)) != int64(headerSize)+n+chunks*tagSize {
			t.Fatalf("%d bytes opened as %d bytes of content", len(data), n)
		}
		if h.found != d || h.n != n {
			t.Fatalf("scanFile found %s, the check %s", h.found, d)
		}
		got, rerr := io.ReadAll(io.NewSectionReader(h.reader(bytes.NewReader(data)), 0, n))
		if rerr != nil || sum(got) != d {
			t.Fatalf("read back: %d bytes, %v", len(got), rerr)
		}
	})
}
