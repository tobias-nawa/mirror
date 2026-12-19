// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"hash"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// maxSumBytes bounds an upstream checksum file. Maven Central sends the bare digest, at most 128 bytes. Starting
// value.
const maxSumBytes = 4096

// hexLen is the length of the hex digest of each algorithm of a checksum file.
var hexLen = map[string]int{"md5": 32, HashSHA1: 40, HashSHA256: 64, HashSHA512: 128}

// trustOrder is the order in which the adapter looks for the checksum file it takes as the hash of a file: SHA-512,
// then SHA-256, then SHA-1. MD5 is never taken: collisions take seconds on a laptop (https://www.win.tue.nl/hashclash/).
//
// SHA-1 is taken only when neither of the others exists, and on Maven Central that is most files: guava
// 33.4.0-jre, maven-core 3.9.9, and junit 3.8.1 have .md5 and .sha1 only (tested with curl on 2026-12-18). A SHA-1
// collision can be computed (https://shattered.io), so two files with one SHA-1 can exist when one party makes
// both, such as the publisher of a package. It does not let anyone else find a file that matches a SHA-1 they did
// not make. The hash record of mirror is a SHA-256 of the bytes mirror received, so a file that changes after
// mirror saw it is still blocked.
var trustOrder = []string{HashSHA512, HashSHA256, HashSHA1}

var errSum = errors.New("the checksum file holds no digest of the expected length")

// parseSum reads the digest of a checksum file as Maven does (ChecksumUtils.read in maven-resolver 1.9): the first
// line that is not empty, trimmed; of "<algorithm> (<file>) = <digest>" the part after the last space, otherwise the
// part before the first space. The digest must be hex of the length of the algorithm. It returns it in lower case.
func parseSum(body []byte, alg string) (string, error) {
	line := ""
	for _, l := range strings.Split(string(body), "\n") {
		if line = strings.TrimSpace(l); line != "" {
			break
		}
	}
	if i := strings.LastIndexByte(line, ' '); i >= 2 && line[i-1] == '=' {
		line = line[i+1:]
	} else if i := strings.IndexByte(line, ' '); i >= 0 {
		line = line[:i]
	}
	if len(line) != hexLen[alg] {
		return "", errSum
	}
	if _, err := hex.DecodeString(line); err != nil {
		return "", errSum
	}
	return strings.ToLower(line), nil
}

// newHash returns the hash function of a checksum algorithm.
func newHash(alg string) hash.Hash {
	switch alg {
	case "md5":
		return md5.New() // only to answer the .md5 file of mirror's own metadata, which Maven asks for
	case HashSHA1:
		return sha1.New()
	case HashSHA256:
		return sha256.New()
	}
	return sha512.New()
}

// digest returns the lower-case hex digest of data under alg.
func digest(alg string, data []byte) string {
	h := newHash(alg)
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// sums fetches the checksum files of one file and keeps each one it read, so a request for a checksum file and the
// search for the trusted hash ask the upstream once per file.
type sums struct {
	f    ecosystem.Fetcher
	file string // the path of the file
	got  map[string][]byte
}

// get returns the body of the checksum file of alg. The error matches ErrNotFound when the upstream has none.
func (s *sums) get(ctx context.Context, alg string) ([]byte, error) {
	if b, ok := s.got[alg]; ok {
		return b, nil
	}
	b, err := fetch(ctx, s.f, s.file+"."+alg, maxSumBytes, "a checksum file")
	if err != nil {
		return nil, err
	}
	s.got[alg] = b
	return b, nil
}

// trustedHash returns the hash the core checks the file against: the digest of the first checksum file in
// trustOrder that the upstream has. A checksum file that holds no valid digest ends the search with no hash, so the
// core blocks the file with hash-missing: an upstream that sends a broken SHA-512 does not get its file checked by
// a weaker one. A failed fetch is an error.
func (s *sums) trustedHash(ctx context.Context) ([]ecosystem.Hash, error) {
	for _, alg := range trustOrder {
		b, err := s.get(ctx, alg)
		if errors.Is(err, ecosystem.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		v, err := parseSum(b, alg)
		if err != nil {
			return nil, nil
		}
		return []ecosystem.Hash{{Algorithm: alg, Value: v}}, nil
	}
	return nil, nil
}
