// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"html"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem/distro/rpm"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/version"
)

func newRPM(t *testing.T) *rpm.Adapter {
	t.Helper()
	a, err := rpm.New(rpm.Options{Normalize: policy.NormalizeRPM, VersionKey: version.RPMKey})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// rpmPackage is one package of a test repository.
type rpmPackage struct {
	name, version, release string
	content                []byte
	// href is the location in the package list; "" means Packages/<name>-<version>-<release>.noarch.rpm.
	href string
	// listed is the content the package list states the checksum of; nil means content.
	listed []byte
	// base is an xml:base attribute of the location, "" for none.
	base string
}

func (p rpmPackage) location() string {
	if p.href != "" {
		return p.href
	}
	return "Packages/" + p.name + "-" + p.version + "-" + p.release + ".noarch.rpm"
}

// rpmRepoOptions change how rpmRepo writes the metadata.
type rpmRepoOptions struct {
	// ext is the extension of the package list: ".gz" by default, "plain" for none. With any other the list is
	// written uncompressed under that extension.
	ext string
	// openSum, when set, is the open-checksum repomd.xml states in place of the right one.
	openSum string
}

// rpmRepo writes a repository below root of u, as createrepo_c lays one out (createrepo_c(8)): the packages, a
// package list repodata/<sha256>-primary.xml<ext>, and repodata/repomd.xml. It returns repomd.xml.
func rpmRepo(u *fakeUpstream, root string, pkgs []rpmPackage, o rpmRepoOptions) []byte {
	var x strings.Builder
	fmt.Fprintf(&x, `<?xml version="1.0" encoding="UTF-8"?>`+"\n"+`<metadata xmlns="http://linux.duke.edu/metadata/common"`+
		` xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="%d">`+"\n", len(pkgs))
	for _, p := range pkgs {
		listed := p.listed
		if listed == nil {
			listed = p.content
		}
		base := ""
		if p.base != "" {
			base = ` xml:base="` + html.EscapeString(p.base) + `"`
		}
		fmt.Fprintf(&x, `<package type="rpm"><name>%s</name><arch>noarch</arch>`+
			`<version epoch="0" ver="%s" rel="%s"/><checksum type="sha256" pkgid="YES">%s</checksum>`+
			`<summary>s</summary><description>d</description><packager/><url/>`+
			`<time file="1700000000" build="1700000000"/><size package="%d" installed="2" archive="300"/>`+
			`<location%s href="%s"/><format><rpm:license>MIT</rpm:license><rpm:provides>`+
			`<rpm:entry name="%s" flags="EQ" epoch="0" ver="%s" rel="%s"/></rpm:provides></format></package>`+"\n",
			p.name, p.version, p.release, sha256Hex(listed), len(listed), base, html.EscapeString(p.location()),
			p.name, p.version, p.release)
		u.set("/"+root+p.location(), p.content, time.Time{})
	}
	x.WriteString("</metadata>\n")
	open := []byte(x.String())
	ext := o.ext
	switch ext {
	case "":
		ext = ".gz"
	case "plain":
		ext = ""
	}
	stored := open
	if ext == ".gz" {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		_, _ = zw.Write(open)
		_ = zw.Close()
		stored = b.Bytes()
	}
	openSum := sha256Hex(open)
	if o.openSum != "" {
		openSum = o.openSum
	}
	name := "repodata/" + sha256Hex(stored) + "-primary.xml" + ext
	u.set("/"+root+name, stored, time.Time{})
	repomd := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>`+"\n"+
		`<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">`+
		`<revision>1</revision><data type="primary"><checksum type="sha256">%s</checksum>`+
		`<open-checksum type="sha256">%s</open-checksum><location href="%s"/><timestamp>1700000000</timestamp>`+
		`<size>%d</size><open-size>%d</open-size></data></repomd>`+"\n",
		sha256Hex(stored), openSum, name, len(stored), len(open))
	u.set("/"+root+"repodata/repomd.xml", repomd, time.Time{})
	return repomd
}

// rpmPrimaryPath returns the path of the package list that repomd names.
func rpmPrimaryPath(t *testing.T, root string, repomd []byte) string {
	t.Helper()
	_, rest, ok := strings.Cut(string(repomd), `<location href="`)
	href, _, ok2 := strings.Cut(rest, `"`)
	if !ok || !ok2 {
		t.Fatalf("repomd.xml names no location: %s", repomd)
	}
	return root + href
}
