// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem/distro/apt"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/version"
)

func newAPT(t *testing.T) *apt.Adapter {
	t.Helper()
	a, err := apt.New(apt.Options{Normalize: policy.NormalizeAPT, VersionKey: version.DebKey})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// aptPackage is one package of a test archive.
type aptPackage struct {
	name, version string
	content       []byte
	// listed is the content the Packages index states the checksum of; nil means content.
	listed []byte
}

// filename is the path of the package below the archive root, as dak lays out a pool.
func (p aptPackage) filename() string {
	return "pool/main/" + p.name[:1] + "/" + p.name + "/" + p.name + "_" + p.version + "_all.deb"
}

// aptOptions change how aptArchive writes the suite.
type aptOptions struct {
	// xzOnly lists and stores the index as Packages.xz only, beside the checksum of the unpacked index.
	xzOnly bool
	// release writes Release and Release.gpg in place of InRelease.
	release bool
	// header is added to the fields of the Release file.
	header string
}

// aptArchive writes the suite trixie of an archive below root of u, as the Debian repository format lays one out:
// the packages in pool/, dists/trixie/main/binary-amd64/Packages.gz, and dists/trixie/InRelease listing the index
// unpacked and compressed with sha256 and sha512. The signature is not real: mirror passes it through. It returns
// the Release text.
func aptArchive(u *fakeUpstream, root string, pkgs []aptPackage, o aptOptions) []byte {
	var idx strings.Builder
	for i, p := range pkgs {
		listed := p.listed
		if listed == nil {
			listed = p.content
		}
		if i > 0 {
			idx.WriteString("\n")
		}
		fmt.Fprintf(&idx, "Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <t@example.org>\n"+
			"Installed-Size: 1\nFilename: %s\nSize: %d\nSHA256: %s\nSection: misc\nPriority: optional\n"+
			"Description: test package\n A package of the test archive.\n", p.name, p.version, p.filename(),
			len(listed), sha256Hex(listed))
		u.set("/"+root+p.filename(), p.content, time.Time{})
	}
	plain := []byte(idx.String())
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(plain)
	_ = zw.Close()
	files := map[string][]byte{"main/binary-amd64/Packages": plain}
	if o.xzOnly {
		files["main/binary-amd64/Packages.xz"] = []byte("not xz")
	} else {
		files["main/binary-amd64/Packages.gz"] = gz.Bytes()
	}
	var rel strings.Builder
	rel.WriteString("Origin: Test\nLabel: Test\nSuite: stable\nCodename: trixie\nDate: Sun, 20 Dec 2026 00:00:00 UTC\n" +
		"Acquire-By-Hash: yes\nArchitectures: amd64\nComponents: main\n" + o.header)
	for _, field := range []string{"SHA256", "SHA512"} {
		rel.WriteString(field + ":\n")
		for _, name := range []string{"main/binary-amd64/Packages", "main/binary-amd64/Packages.gz",
			"main/binary-amd64/Packages.xz"} {
			b, ok := files[name]
			if !ok {
				continue
			}
			sum := sha256Hex(b)
			if field == "SHA512" {
				s := sha512.Sum512(b)
				sum = hex.EncodeToString(s[:])
			}
			fmt.Fprintf(&rel, " %s %d %s\n", sum, len(b), name)
			if name != "main/binary-amd64/Packages" {
				u.set("/"+root+"dists/trixie/"+name, b, time.Time{})
				u.set("/"+root+"dists/trixie/main/binary-amd64/by-hash/"+field+"/"+sum, b, time.Time{})
			}
		}
	}
	text := []byte(rel.String())
	if o.release {
		u.set("/"+root+"dists/trixie/Release", text, time.Time{})
		u.set("/"+root+"dists/trixie/Release.gpg", []byte(testSignature), time.Time{})
		return text
	}
	signed := "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + string(text) + testSignature
	u.set("/"+root+"dists/trixie/InRelease", []byte(signed), time.Time{})
	return []byte(signed)
}

const testSignature = "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n"

// byHashReads returns the fetches of the by-hash files of the test archive, by which the adapter reads its index.
func byHashReads(u *fakeUpstream) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for p, c := range u.hits {
		if strings.Contains(p, "/by-hash/") {
			n += c
		}
	}
	return n
}
