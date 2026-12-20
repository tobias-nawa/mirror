// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"strings"

	"github.com/tobias-nawa/mirror/internal/archive"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The hash algorithms the adapters put into ecosystem.File.Hashes; each adapter documents the names it uses. The
// hex ones are lower-case hex digests of the file. h1 and h1-go.mod are the base64 text after "h1:" in a go.sum
// line (https://go.dev/ref/mod#go-sum-files).
const (
	algSHA256 = "sha256"
	algSHA512 = "sha512"
	// algSHA1 is the last choice of Maven, for a file whose upstream states nothing stronger. The sha256 of the
	// bytes is what the hash record holds.
	algSHA1  = "sha1"
	algH1    = "h1"
	algH1Mod = "h1-go.mod"
)

// recordAlg is the name the hash record stores for an algorithm. The schema allows a-z and 0-9 only, and the hash
// of a go.mod file is an h1 hash of its own record.
func recordAlg(alg string) string {
	if alg == algH1Mod {
		return algH1
	}
	return alg
}

func isHex(alg string) bool { return alg == algSHA256 || alg == algSHA512 || alg == algSHA1 }

// knownAlg reports whether the core can compute alg. A hash of another algorithm cannot verify the file, so it
// counts as no hash: check 4 blocks a file with no known hash with hash-missing, in the version list too.
func knownAlg(alg string) bool { return isHex(alg) || alg == algH1 || alg == algH1Mod }

// knownHashes returns the stated hashes the core can compute.
func knownHashes(hashes []ecosystem.Hash) []ecosystem.Hash {
	var out []ecosystem.Hash
	for _, h := range hashes {
		if knownAlg(h.Algorithm) {
			out = append(out, h)
		}
	}
	return out
}

// sameValue compares two values of one algorithm: a hex digest in any case, a base64 value exactly.
func sameValue(alg, a, b string) bool {
	if isHex(alg) {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// differsFromRecord reports whether the upstream states a hash for f that the hash record contradicts: the sha256,
// or the hash of the type with the algorithm the record names (check 4 when the metadata is read).
func differsFromRecord(f ecosystem.File, rec store.HashRecord) bool {
	for _, h := range f.Hashes {
		switch {
		case h.Algorithm == algSHA256:
			if !sameValue(algSHA256, h.Value, hex.EncodeToString(rec.SHA256[:])) {
				return true
			}
		case recordAlg(h.Algorithm) == rec.TypeHashAlg && rec.TypeHashAlg != "":
			if !sameValue(h.Algorithm, h.Value, rec.TypeHash) {
				return true
			}
		}
	}
	return false
}

// typeHash returns the hash the record keeps next to the sha256: the first known stated hash that is not a sha256.
func typeHash(hashes []ecosystem.Hash) (alg, value string) {
	for _, h := range knownHashes(hashes) {
		if h.Algorithm != algSHA256 {
			return recordAlg(h.Algorithm), h.Value
		}
	}
	return "", ""
}

// hashers computes the stated hashes of a download. The digests of the whole stream run while the bytes are
// written to the temp file; sha256 comes from the blob store, and the h1 hashes after the download.
type hashers struct {
	stream map[string]hash.Hash
	post   []string
}

func newHashers(algs []string) (*hashers, error) {
	h := &hashers{stream: map[string]hash.Hash{}}
	for _, alg := range algs {
		switch alg {
		case algSHA512:
			h.stream[alg] = sha512.New()
		case algSHA1:
			h.stream[alg] = sha1.New()
		case algSHA256, algH1, algH1Mod:
			h.post = append(h.post, alg)
		default:
			return nil, fmt.Errorf("the adapter names the hash algorithm %q, which the core does not know", alg)
		}
	}
	return h, nil
}

// Write feeds every streaming digest. A hash.Hash never returns an error.
func (h *hashers) Write(p []byte) (int, error) {
	for _, d := range h.stream {
		d.Write(p)
	}
	return len(p), nil
}

// goFile names the module and version of a Go module zip, which its h1 hash checks every entry name against.
type goFile struct {
	module, version string
}

// values returns the value of every algorithm for the content of r, whose sha256 is d.
func (h *hashers) values(ctx context.Context, r io.ReaderAt, size int64, d blob.Digest, gf goFile,
	lim archive.Limits) (map[string]string, error) {
	out := make(map[string]string, len(h.stream)+len(h.post))
	for alg, s := range h.stream {
		out[alg] = hex.EncodeToString(s.Sum(nil))
	}
	for _, alg := range h.post {
		switch alg {
		case algSHA256:
			out[alg] = d.String()
		case algH1Mod:
			out[alg] = archive.GoModHash([sha256.Size]byte(d.Bytes()))
		case algH1:
			v, err := archive.GoZipHash(ctx, r, size, gf.module, gf.version, lim)
			if err != nil {
				return nil, err
			}
			out[alg] = v
		}
	}
	return out, nil
}
