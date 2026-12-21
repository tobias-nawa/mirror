// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// Limits of the Packages parser. Starting values: the longest stanza of Debian trixie main is far below them.
const (
	// maxPackagesLine bounds one line of a Packages index.
	maxPackagesLine = 256 << 10
	// maxStanzaBytes bounds one stanza, every line counted, continuation lines and repeated fields included.
	maxStanzaBytes = 4 << 20
	// maxStanzaFields bounds the fields of one stanza.
	maxStanzaFields = 256
)

var (
	errPackages    = errors.New("the Packages index is not a list of stanzas of fields")
	errRepeated    = errors.New("a stanza of the Packages index names a field twice")
	errStanzaSize  = errors.New("a stanza of the Packages index is larger than mirror reads")
	errPackagesSum = errors.New("the unpacked Packages index does not match the checksum in the Release file")
	errTooMany     = ecosystem.Errorf(ecosystem.CodeSizeLimit, "the Packages index names more than %d packages",
		maxPackages)
)

// pkgFile is a package of a Packages index: its name and version for the policy, and its checksums. An entry
// whose name or version the adapter refuses has an empty name: the file is listed, and nothing is served from it.
type pkgFile struct {
	name, version  string
	sha256, sha512 string // empty when the index states none, or when two stanzas name the file
}

// index is a Packages index by the Filename of each package, relative to the archive root.
type index struct {
	files map[string]pkgFile
}

// lookup returns the package of a Filename of the index.
func (idx *index) lookup(name string) (pkgFile, bool) {
	f, ok := idx.files[name]
	return f, ok
}

// The memory of an index besides the bytes of its strings: the map header, and per entry the string headers of the
// key and of pkgFile (5 x 16 bytes), the free slots of the map, the field names that the line of a kept value
// carries ("Filename: ", "SHA256: "), and the rounding of each string to an allocation size. Measured with
// runtime.MemStats on Go 1.27.5 for indexes of 1,000 to 300,000 packages (2026-12-21): 217 to 251 bytes per entry
// besides the string bytes; entryCost takes the highest, rounded up.
const (
	indexCost = 64
	entryCost = 256
)

// weight is the cost of the index in the cache: the bytes of its strings and of the map that holds them.
func (idx *index) weight() int64 {
	w := int64(indexCost)
	for name, f := range idx.files {
		w += int64(entryCost + len(name) + len(f.name) + len(f.version) + len(f.sha256) + len(f.sha512))
	}
	return w
}

// stanza is the part of a stanza that the adapter reads, with the counts the limits need.
type stanza struct {
	fields map[string]string
	bytes  int
	last   string // the field a continuation line belongs to
}

// parsePackages reads an unpacked Packages index from r (Debian repository format, "Packages Indices"; Debian
// Policy 5.1) and checks it against sum, its sha256 from the Release file. decodePackages reads to the end of r,
// so the checksum covers every byte.
func (a *Adapter) parsePackages(r io.Reader, sum string) (*index, error) {
	h := sha256.New()
	idx, err := a.decodePackages(io.TeeReader(r, h))
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return nil, errPackagesSum
	}
	return idx, nil
}

// decodePackages reads the stanzas of r. A line longer than maxPackagesLine, a stanza larger than maxStanzaBytes,
// a field named twice in a stanza, and a line that is neither a field nor a continuation fail the whole index.
func (a *Adapter) decodePackages(r io.Reader) (*index, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxPackagesLine)
	idx := &index{files: map[string]pkgFile{}}
	st := stanza{fields: map[string]string{}}
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			if err := a.addStanza(idx, &st); err != nil {
				return nil, err
			}
			continue
		}
		if err := st.add(line); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, errStanzaSize
		}
		return nil, err
	}
	if err := a.addStanza(idx, &st); err != nil {
		return nil, err
	}
	return idx, nil
}

// add reads one line of a stanza.
func (st *stanza) add(line string) error {
	st.bytes += len(line) + 1
	if st.bytes > maxStanzaBytes {
		return errStanzaSize
	}
	if line[0] == ' ' || line[0] == '\t' {
		if st.last == "" {
			return errPackages
		}
		if _, read := readFields[st.last]; read {
			// The fields the adapter reads are single-line; a continuation would change their meaning.
			return errPackages
		}
		return nil
	}
	key, value, ok := strings.Cut(line, ":")
	if !ok || key == "" || strings.ContainsAny(key, " \t") {
		return errPackages
	}
	name := strings.ToLower(key)
	if _, dup := st.fields[name]; dup {
		return errRepeated
	}
	if len(st.fields) >= maxStanzaFields {
		return errStanzaSize
	}
	// Every field name is kept, with an empty value for the ones the adapter does not read, so a repeat of any
	// field is found.
	st.fields[name] = ""
	if _, read := readFields[name]; read {
		st.fields[name] = strings.TrimSpace(value)
	}
	st.last = name
	return nil
}

// readFields are the fields of a stanza the adapter reads.
var readFields = map[string]struct{}{"package": {}, "version": {}, "filename": {}, "sha256": {}, "sha512": {}}

// addStanza puts the package of st into idx and empties st. A stanza without Filename names no file and is
// skipped. A Filename that is no clean relative path never matches a client path and is skipped too. A Filename
// that two stanzas name with other checksums keeps no checksum.
func (a *Adapter) addStanza(idx *index, st *stanza) error {
	defer func() {
		clear(st.fields)
		st.bytes, st.last = 0, ""
	}()
	name := st.fields["filename"]
	if name == "" || distro.CheckPath(name) != nil {
		return nil
	}
	f := a.packageOf(st.fields)
	if old, ok := idx.files[name]; ok {
		if old != f {
			idx.files[name] = pkgFile{name: old.name, version: old.version}
		}
		return nil
	}
	if len(idx.files) >= a.maxPackages {
		return errTooMany
	}
	idx.files[name] = f
	return nil
}

// packageOf returns the package of a stanza. A checksum that is not hex of its length is left out, so the core
// blocks the file with hash-missing.
func (a *Adapter) packageOf(fields map[string]string) pkgFile {
	var f pkgFile
	if s := fields["sha256"]; len(s) == 64 && isHex(s) {
		f.sha256 = s
	}
	if s := fields["sha512"]; len(s) == 128 && isHex(s) {
		f.sha512 = s
	}
	name, err := a.normalize(fields["package"])
	if err != nil {
		return f
	}
	v, err := a.versionKey(fields["version"])
	if err != nil {
		return f
	}
	f.name, f.version = name, v
	return f
}
