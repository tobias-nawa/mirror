// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"bytes"
	"context"
	"crypto/sha256"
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
// the package list unpacked, as the core would return it.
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

// pkg is a package element of a test package list.
type pkg struct {
	name, epoch, ver, rel, href, alg, sum, base string
}

func (p pkg) xml() string {
	alg := p.alg
	if alg == "" {
		alg = HashSHA256
	}
	epoch := ""
	if p.epoch != "" {
		epoch = ` epoch="` + p.epoch + `"`
	}
	base := ""
	if p.base != "" {
		base = ` xml:base="` + p.base + `"`
	}
	return fmt.Sprintf(`<package type="rpm"><name>%s</name><arch>noarch</arch><version%s ver="%s" rel="%s"/>`+
		`<checksum type="%s" pkgid="YES">%s</checksum><summary>s</summary><location%s href="%s"/>`+
		`<format><rpm:license>MIT</rpm:license></format></package>`+"\n", p.name, epoch, p.ver, p.rel, alg, p.sum,
		base, p.href)
}

func primaryXML(pkgs ...pkg) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<metadata xmlns="http://linux.duke.edu/metadata/common"` +
		` xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="1">` + "\n")
	for _, p := range pkgs {
		b.WriteString(p.xml())
	}
	b.WriteString("</metadata>\n")
	return []byte(b.String())
}

// data is a data element of a test repomd.xml.
type data struct {
	typ, href, alg, sum, openAlg, openSum string
}

func repomdXML(ds ...data) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<repomd xmlns="http://linux.duke.edu/metadata/repo">` +
		`<revision>1</revision>`)
	for _, d := range ds {
		open := ""
		if d.openSum != "" {
			open = fmt.Sprintf(`<open-checksum type="%s">%s</open-checksum>`, d.openAlg, d.openSum)
		}
		fmt.Fprintf(&b, `<data type="%s"><checksum type="%s">%s</checksum>%s<location href="%s"/>`+
			`<size>1</size></data>`, d.typ, d.alg, d.sum, open, d.href)
	}
	b.WriteString("</repomd>\n")
	return []byte(b.String())
}

// repo stores a repository at root: a package list with pkgs, stored unpacked under a .gz name, and repomd.xml.
// It returns the path of the package list.
func repo(f *fake, root string, pkgs ...pkg) string {
	primary := primaryXML(pkgs...)
	name := "repodata/" + sum(primary) + "-primary.xml.gz"
	f.set(root+name, primary)
	f.set(root+"repodata/repomd.xml", repomdXML(data{typ: "primary", href: name, alg: HashSHA256,
		sum: strings.Repeat("a", 64), openAlg: HashSHA256, openSum: sum(primary)}))
	return root + name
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

// normalize and versionKey stand in for policy.NormalizeRPM and version.RPMKey, which this package may not import:
// they refuse what the real rules refuse in these tests.
func normalize(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, " /:") {
		return "", errors.New("bad name")
	}
	return name, nil
}

func versionKey(v string) (string, error) {
	if !strings.Contains(v, ":") {
		v = "0:" + v
	}
	if strings.ContainsAny(v, " /") || strings.HasSuffix(v, "-") || strings.Contains(v, ":-") {
		return "", errors.New("bad version")
	}
	return v, nil
}

// fileReq is a request for path on the mirror "m", as the core sets it.
func fileReq(path string) ecosystem.Request {
	return fileReqOn("m", path)
}

func fileReqOn(mirror, path string) ecosystem.Request {
	return ecosystem.Request{Kind: ecosystem.KindFile, Path: path, Mirror: mirror,
		Upstream: "https://" + mirror + ".example/"}
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ee *ecosystem.Error
	if !errors.As(err, &ee) || ee.Code != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
}
