// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestParsePackages(t *testing.T) {
	a := testAdapter(t)
	h := strings.Repeat("a", 64)
	text := packagesText(deb{"demo", "1.0-1", "pool/main/d/demo/demo_1.0-1_all.deb", h},
		deb{"Bad_Name", "1.0", "pool/main/b/bad.deb", h},
		deb{"demo", "bad version", "pool/main/d/demo/bad.deb", h},
		deb{"dup", "1", "pool/dup.deb", h}, deb{"dup", "2", "pool/dup.deb", strings.Repeat("b", 64)},
		deb{"same", "1", "pool/same.deb", h}, deb{"same", "1", "pool/same.deb", h},
		deb{"nohash", "1", "pool/nohash.deb", "zz"}, deb{"path", "1", "../x.deb", h})
	text = append(text, "\nPackage: virtual\nVersion: 1\n"...)
	idx, err := a.parsePackages(bytes.NewReader(text), sum(text))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		path string
		want pkgFile
		ok   bool
	}{
		{"pool/main/d/demo/demo_1.0-1_all.deb", pkgFile{name: "demo", version: "0:1.0-1", sha256: h}, true},
		{"pool/main/b/bad.deb", pkgFile{sha256: h}, true},
		{"pool/main/d/demo/bad.deb", pkgFile{sha256: h}, true},
		{"pool/dup.deb", pkgFile{name: "dup", version: "0:1"}, true},
		{"pool/same.deb", pkgFile{name: "same", version: "0:1", sha256: h}, true},
		{"pool/nohash.deb", pkgFile{name: "nohash", version: "0:1"}, true},
		{"../x.deb", pkgFile{}, false},
	}
	for _, tt := range tests {
		if got, ok := idx.lookup(tt.path); got != tt.want || ok != tt.ok {
			t.Errorf("lookup(%q) = %+v, %v, want %+v, %v", tt.path, got, ok, tt.want, tt.ok)
		}
	}
	// The six entries cost entryCost each besides their strings: 4 sha256 of 64 bytes, the version keys, the
	// names, and the paths.
	strs := 4*64 + len("demo0:1.0-1dup0:1same0:1nohash0:1") + len("pool/main/d/demo/demo_1.0-1_all.deb"+
		"pool/main/b/bad.deb"+"pool/main/d/demo/bad.deb"+"pool/dup.deb"+"pool/same.deb"+"pool/nohash.deb")
	if w := idx.weight(); w != int64(indexCost+6*entryCost+strs) {
		t.Errorf("weight = %d, want %d", w, indexCost+6*entryCost+strs)
	}
}

func TestParsePackagesRefuses(t *testing.T) {
	a := testAdapter(t)
	tests := []struct {
		name, text string
		err        error
	}{
		{"no colon", "Package demo\n", errPackages},
		{"empty name", ": x\n", errPackages},
		{"space in name", "Pack age: x\n", errPackages},
		{"continuation first", " x\n", errPackages},
		{"continuation of a read field", "Package: a\nFilename: x\n y\n", errPackages},
		{"field twice", "Package: a\nVersion: 1\nversion: 2\n", errRepeated},
		{"unread field twice", "Package: a\nTag: x\nTag: y\n", errRepeated},
		{"long line", "Package: " + strings.Repeat("a", maxPackagesLine) + "\n", errStanzaSize},
		{"large stanza", "Package: a\nDescription: x\n" + strings.Repeat(" "+strings.Repeat("y", 1000)+"\n",
			maxStanzaBytes/1000), errStanzaSize},
		{"many fields", manyFields(maxStanzaFields + 1), errStanzaSize},
	}
	for _, tt := range tests {
		text := []byte(tt.text)
		if _, err := a.parsePackages(bytes.NewReader(text), sum(text)); !errors.Is(err, tt.err) {
			t.Errorf("%s: err = %v, want %v", tt.name, err, tt.err)
		}
	}
	text := packagesText(deb{"demo", "1", "pool/demo.deb", strings.Repeat("a", 64)})
	if _, err := a.parsePackages(bytes.NewReader(text), sum([]byte("other"))); !errors.Is(err, errPackagesSum) {
		t.Errorf("wrong checksum: err = %v", err)
	}
}

func manyFields(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("X-" + itoa(i) + ": v\n")
	}
	return b.String()
}

func TestParsePackagesTooMany(t *testing.T) {
	a := testAdapter(t)
	a.maxPackages = 2
	h := strings.Repeat("a", 64)
	text := packagesText(deb{"a1", "1", "pool/1.deb", h}, deb{"a2", "1", "pool/2.deb", h},
		deb{"a3", "1", "pool/3.deb", h})
	_, err := a.parsePackages(bytes.NewReader(text), sum(text))
	wantCode(t, err, "size-limit")
}

// A stanza separator may be a line of spaces, and the index may use CRLF line ends.
func TestParsePackagesSeparators(t *testing.T) {
	a := testAdapter(t)
	h := strings.Repeat("a", 64)
	text := []byte("Package: a1\r\nVersion: 1\r\nFilename: p/1.deb\r\nSHA256: " + h + "\r\n \t\r\n" +
		"Package: a2\nVersion: 1\nFilename: p/2.deb\nSHA256: " + h + "\n\n\n")
	idx, err := a.parsePackages(bytes.NewReader(text), sum(text))
	if err != nil || len(idx.files) != 2 || idx.files["p/1.deb"].name != "a1" {
		t.Errorf("index = %+v, %v", idx, err)
	}
}
