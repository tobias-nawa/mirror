// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// fake is a DecodingFetcher over documents by source. GetDecoded returns a document as it is stored: a test stores
// a Packages index unpacked under its .gz name, as the core would return it.
type fake struct {
	mu   sync.Mutex
	docs map[string][]byte
	errs map[string]error
	hits map[string]int
}

func newFake() *fake {
	return &fake{docs: map[string][]byte{}, errs: map[string]error{}, hits: map[string]int{}}
}

func (f *fake) Get(_ context.Context, source, _ string) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits[source]++
	if err := f.errs[source]; err != nil {
		return nil, err
	}
	b, ok := f.docs[source]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ecosystem.ErrNotFound, source)
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (f *fake) GetDecoded(ctx context.Context, source, encoding string, _ int64) (io.ReadCloser, error) {
	if encoding != distro.Plain && encoding != distro.Gzip {
		return nil, ecosystem.Errorf(ecosystem.CodeFormatUnsupported, "no %s", encoding)
	}
	return f.Get(ctx, source, "")
}

func (f *fake) set(path string, b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.docs[distro.Source(path)] = b
}

func (f *fake) fail(path string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs[distro.Source(path)] = err
}

func (f *fake) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.hits {
		n += c
	}
	return n
}

// reads returns the fetches of files below the folder dir, such as an index folder with its by-hash files.
func (f *fake) reads(dir string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for p, c := range f.hits {
		if strings.HasPrefix(p, distro.Source(dir)) {
			n += c
		}
	}
	return n
}

func (f *fake) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[distro.Source(path)]
}

// onlyGet is a Fetcher that cannot decompress.
type onlyGet struct{ f *fake }

func (o onlyGet) Get(ctx context.Context, source, accept string) (io.ReadCloser, error) {
	return o.f.Get(ctx, source, accept)
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func sum512(b []byte) string {
	s := sha512.Sum512(b)
	return hex.EncodeToString(s[:])
}

// deb is a stanza of a test Packages index.
type deb struct {
	name, version, filename, sha256 string
}

func (d deb) stanza() string {
	return fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: all\nDescription: test\n a package\n .\n more\n"+
		"Filename: %s\nSize: 1\nSHA256: %s\n", d.name, d.version, d.filename, d.sha256)
}

func packagesText(debs ...deb) []byte {
	var parts []string
	for _, d := range debs {
		parts = append(parts, d.stanza())
	}
	return []byte(strings.Join(parts, "\n"))
}

// file is a line of a test Release file: the content whose sha256 it states, and the path.
type file struct {
	path    string
	content []byte
}

// releaseText returns a Release file that lists files with their sha256, sha512, and a stale MD5Sum.
func releaseText(extra string, files ...file) []byte {
	var b strings.Builder
	b.WriteString("Origin: Test\nSuite: stable\nCodename: trixie\nDate: Mon, 21 Dec 2026 00:00:00 UTC\n" + extra +
		"MD5Sum:\n 00000000000000000000000000000000 1 main/binary-amd64/Packages\nSHA256:\n")
	for _, f := range files {
		fmt.Fprintf(&b, " %s %d %s\n", sum(f.content), len(f.content), f.path)
	}
	b.WriteString("SHA512:\n")
	for _, f := range files {
		fmt.Fprintf(&b, " %s %d %s\n", sum512(f.content), len(f.content), f.path)
	}
	return []byte(b.String())
}

// clearsign wraps a Release file as a clearsigned InRelease, with the dash escaping of RFC 4880.
func clearsign(text []byte) []byte {
	var b strings.Builder
	b.WriteString(armorSigned + "\nHash: SHA512\n\n")
	for line := range strings.Lines(string(text)) {
		if strings.HasPrefix(line, "-") {
			b.WriteString("- ")
		}
		b.WriteString(line)
	}
	b.WriteString(armorSignature + "\n\nAAAA\n-----END PGP SIGNATURE-----\n")
	return []byte(b.String())
}

// archive stores a suite at dists/trixie/ with one Packages index for amd64, stored unpacked under the .gz name and
// at its by-hash location, and an InRelease with Acquire-By-Hash that lists the index both unpacked and as .gz
// (whose stated content is the unpacked text, so that the fake can serve it). It returns the path of the .gz index.
func archive(f *fake, debs ...deb) string {
	return archiveWith(f, "Acquire-By-Hash: yes\n", debs...)
}

// archiveWith is archive with the extra fields of the Release file.
func archiveWith(f *fake, extra string, debs ...deb) string {
	text := packagesText(debs...)
	gz := "dists/trixie/main/binary-amd64/Packages.gz"
	f.set(gz, text)
	f.set("dists/trixie/main/binary-amd64/by-hash/SHA256/"+sum(text), text)
	f.set("dists/trixie/InRelease", clearsign(releaseText(extra,
		file{"main/binary-amd64/Packages", text}, file{"main/binary-amd64/Packages.gz", text})))
	return gz
}

func testAdapter(t *testing.T) *Adapter {
	t.Helper()
	a, err := New(Options{Normalize: normalize, VersionKey: versionKey,
		Now: func() time.Time { return time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// normalize and versionKey stand in for policy.NormalizeAPT and version.DebKey, which this package may not import:
// they refuse what the real rules refuse in these tests.
func normalize(name string) (string, error) {
	if len(name) < 2 || strings.ContainsAny(name, " /:_") {
		return "", errors.New("bad name")
	}
	return name, nil
}

func versionKey(v string) (string, error) {
	if v == "" || strings.ContainsAny(v, " /") {
		return "", errors.New("bad version")
	}
	if !strings.Contains(v, ":") {
		v = "0:" + v
	}
	return v, nil
}

// fileReq is a request for path on the mirror "m", as the core sets it.
func fileReq(pkg, path string) ecosystem.Request {
	return fileReqOn("m", pkg, path)
}

func fileReqOn(mirror, pkg, path string) ecosystem.Request {
	return ecosystem.Request{Kind: ecosystem.KindFile, Package: pkg, Path: path, Mirror: mirror,
		Upstream: "https://" + mirror + ".example/"}
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ee *ecosystem.Error
	if !errors.As(err, &ee) || ee.Code != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
}

// one returns the single file of md.
func one(t *testing.T, md ecosystem.Metadata) (ecosystem.Version, ecosystem.File) {
	t.Helper()
	if len(md.Versions) != 1 || len(md.Versions[0].Files) != 1 {
		t.Fatalf("metadata = %+v, want one version with one file", md)
	}
	return md.Versions[0], md.Versions[0].Files[0]
}
