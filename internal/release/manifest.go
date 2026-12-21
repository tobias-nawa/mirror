// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"encoding/base64"
	"fmt"
	"math"
	"strings"
	"time"
)

// Limits of the manifest (docs/concepts/15-updates.md, The release manifest).
const (
	MaxManifest = 64 << 10
	maxFiles    = 32
	maxRevoke   = 2
	maxFileSize = 256 << 20
	maxFileName = 128
	maxSchema   = math.MaxInt32
)

// Manifest is a parsed release manifest.
type Manifest struct {
	Version   string
	Candidate bool
	Sequence  uint64
	Published time.Time
	// Schema is the number of the last migration of the database in this release.
	Schema uint64
	// Revoke holds the key ids of release keys that this manifest revokes.
	Revoke []string
	Files  []File
}

// File is one file of a release with its size and SHA-256.
type File struct {
	Name   string
	Size   int64
	SHA256 [32]byte
}

// parseManifest reads a release manifest by every rule of the format and refuses the whole file on the first
// break.
func parseManifest(data []byte) (Manifest, error) {
	lines, err := splitLines(data, MaxManifest)
	if err != nil {
		return Manifest{}, fmt.Errorf("release manifest: %w", err)
	}
	p := &parser{lines: lines}
	p.header("mirror-release-manifest")
	var m Manifest
	m.Version = p.value("version")
	if p.err == nil {
		if _, err := parseVersion(m.Version); err != nil {
			p.fail("%v", err)
		}
	}
	m.Candidate = strings.Contains(m.Version, "-rc.")
	want := "stable"
	if m.Candidate {
		want = "candidate"
	}
	if ch := p.value("channel"); p.err == nil && ch != want {
		p.fail("channel %q does not fit the version %s", printable(ch), m.Version)
	}
	m.Sequence = p.number("sequence", 1, math.MaxInt64)
	m.Published = p.date("published")
	m.Schema = p.number("schema", 0, maxSchema)
	m.Revoke = p.revocations()
	m.Files = p.files()
	if err := p.end(); err != nil {
		return Manifest{}, fmt.Errorf("release manifest: %w", err)
	}
	return m, nil
}

// revocations reads up to maxRevoke lines "revoke <key id>".
func (p *parser) revocations() []string {
	var out []string
	for p.next("revoke") {
		id := p.value("revoke")
		if !isKeyID(id) {
			p.fail("revoke %q is not a key id of the form SHA256:<43 base64 characters>", printable(id))
		}
		for _, o := range out {
			if o == id {
				p.fail("the key %s is revoked twice", id)
			}
		}
		out = append(out, id)
	}
	if len(out) > maxRevoke {
		p.fail("more than %d revocations", maxRevoke)
	}
	return out
}

// files reads 1 to maxFiles lines "file <name> <size> <sha256>".
func (p *parser) files() []File {
	var out []File
	seen := map[string]bool{}
	for p.next("file") && len(out) <= maxFiles {
		f := p.fields("file", 3)
		file := File{Name: f[0]}
		if p.err == nil && !isFileName(file.Name) {
			p.fail("file name %q may hold only a-z, 0-9, '.', '_', and '-', up to %d characters", printable(f[0]),
				maxFileName)
		}
		if p.err == nil && seen[file.Name] {
			p.fail("file %s is listed twice", file.Name)
		}
		seen[file.Name] = true
		// parseNumber already bounds the size; the check here keeps the int64 conversion visibly safe.
		if n := p.parseNumber("file size", f[1], 1, maxFileSize); n <= maxFileSize {
			file.Size = int64(n)
		}
		file.SHA256 = p.hash("file hash", f[2])
		out = append(out, file)
	}
	if p.err == nil && (len(out) == 0 || len(out) > maxFiles) {
		p.fail("a manifest lists 1 to %d files, not %d", maxFiles, len(out))
	}
	return out
}

func isFileName(s string) bool {
	if s == "" || len(s) > maxFileName || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// isKeyID reports the form of KeyID: "SHA256:" and the 32 bytes of a hash in base64 without padding.
func isKeyID(s string) bool {
	rest, ok := strings.CutPrefix(s, "SHA256:")
	if !ok {
		return false
	}
	b, err := base64.RawStdEncoding.Strict().DecodeString(rest)
	return err == nil && len(b) == 32
}

// File returns the file of the manifest with the name.
func (m Manifest) File(name string) (File, bool) {
	for _, f := range m.Files {
		if f.Name == name {
			return f, true
		}
	}
	return File{}, false
}

// BinaryName is the name of the program of a release for one system: mirror_<version>_<os>_<arch>, with .exe on
// Windows.
func BinaryName(version, goos, goarch string) string {
	name := "mirror_" + version + "_" + goos + "_" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}
