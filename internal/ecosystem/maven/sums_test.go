// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// TestParseSum reads the forms of a checksum file that ChecksumUtils.read of maven-resolver reads.
func TestParseSum(t *testing.T) {
	sha1 := "99129f16442844f6a4a11ae22fbbee40b14d774f"
	tests := []struct{ body, alg, want string }{
		{sha1, HashSHA1, sha1},
		{strings.ToUpper(sha1) + "\n", HashSHA1, sha1},
		{"\n\r\n  " + sha1 + "  junit-3.8.1.jar\r\n", HashSHA1, sha1},
		{"SHA1 (junit-3.8.1.jar) = " + sha1, HashSHA1, sha1},
		{"x= " + sha1, HashSHA1, sha1},
		{"1f40fb782a4f2cf78f161d32670f7a3a", "md5", "1f40fb782a4f2cf78f161d32670f7a3a"},
		{jar880S512, HashSHA512, jar880S512},
	}
	for _, tt := range tests {
		got, err := parseSum([]byte(tt.body), tt.alg)
		if err != nil || got != tt.want {
			t.Errorf("parseSum(%q, %s) = %q, %v, want %q", tt.body, tt.alg, got, err, tt.want)
		}
	}
	for _, tt := range []struct{ body, alg string }{
		{"", HashSHA1}, {sha1[1:], HashSHA1}, {sha1 + "0", HashSHA1}, {sha1, HashSHA256}, {"g" + sha1[1:], HashSHA1},
		{"<html>" + sha1, HashSHA1}, {"= " + sha1, HashSHA1}, {sha1, "crc32"},
	} {
		if got, err := parseSum([]byte(tt.body), tt.alg); !errors.Is(err, errSum) {
			t.Errorf("parseSum(%q, %s) = %q, %v, want %v", tt.body, tt.alg, got, err, errSum)
		}
	}
}

func TestDigest(t *testing.T) {
	tests := map[string]string{
		"md5":      "d41d8cd98f00b204e9800998ecf8427e",
		HashSHA1:   "da39a3ee5e6b4b0d3255bfef95601890afd80709",
		HashSHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		HashSHA512: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
			"47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
	}
	for alg, want := range tests {
		if got := digest(alg, nil); got != want {
			t.Errorf("digest(%s) = %s, want %s", alg, got, want)
		}
	}
}

// TestTrustedHash takes SHA-512, then SHA-256, then SHA-1, never MD5, and stops at the first checksum file that
// exists, also when it is broken.
func TestTrustedHash(t *testing.T) {
	sha1 := strings.Repeat("1", 40)
	sha256 := strings.Repeat("2", 64)
	tests := []struct {
		name  string
		files map[string]string
		want  []ecosystem.Hash
	}{
		{"all", map[string]string{"sha1": sha1, "sha256": sha256, "sha512": jar880S512, "md5": strings.Repeat("5", 32)},
			[]ecosystem.Hash{{Algorithm: HashSHA512, Value: jar880S512}}},
		{"sha256 and sha1", map[string]string{"sha1": sha1, "sha256": sha256},
			[]ecosystem.Hash{{Algorithm: HashSHA256, Value: sha256}}},
		{"sha1 only", map[string]string{"sha1": sha1}, []ecosystem.Hash{{Algorithm: HashSHA1, Value: sha1}}},
		{"md5 only", map[string]string{"md5": strings.Repeat("5", 32)}, nil},
		{"broken sha512", map[string]string{"sha512": "x", "sha1": sha1}, nil},
		{"none", map[string]string{}, nil},
	}
	for _, tt := range tests {
		f := newFakeFetcher()
		for alg, body := range tt.files {
			f.docs["x.jar."+alg] = body
		}
		s := &sums{f: f, file: "x.jar", got: map[string][]byte{}}
		got, err := s.trustedHash(context.Background())
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: trustedHash = %+v, %v, want %+v", tt.name, got, err, tt.want)
		}
	}
	f := newFakeFetcher()
	f.errs["x.jar.sha256"] = errBroken
	s := &sums{f: f, file: "x.jar", got: map[string][]byte{}}
	if _, err := s.trustedHash(context.Background()); !errors.Is(err, errBroken) {
		t.Errorf("trustedHash = %v, want %v", err, errBroken)
	}
	f = newFakeFetcher()
	f.docs["x.jar.sha1"] = strings.Repeat("1", maxSumBytes+1)
	s = &sums{f: f, file: "x.jar", got: map[string][]byte{}}
	_, err := s.trustedHash(context.Background())
	wantCode(t, err, ecosystem.CodeSizeLimit)
}

// The adapter asks for each checksum file once per request.
func TestSumsAskOnce(t *testing.T) {
	a := newAdapter(t)
	f := guavaFetcher()
	if _, err := a.Metadata(context.Background(), f, parse(t, a, guavaJar+".sha1")); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range f.gets {
		if s == guavaJar+".sha1" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("asked %d times for the .sha1 file: %v", n, f.gets)
	}
}
