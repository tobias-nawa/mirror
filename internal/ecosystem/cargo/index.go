// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Limits on an upstream index file. The index format sets none.
const (
	// maxIndexBytes: index.crates.io sent 9919 bytes for the 38 versions of itoa on 2026-12-18. Starting value.
	maxIndexBytes = 64 << 20
	// maxLines bounds the lines of one index file. Starting value.
	maxLines = 100000
	// maxLineBytes bounds one line. The longest line of itoa had 445 bytes. Starting value.
	maxLineBytes = 1 << 20
	// sha256HexLen is the length of a hex sha256 digest.
	sha256HexLen = 64
)

var (
	errDuplicateVersion = errors.New("the index file lists one version twice")
	errSpellings        = errors.New("the index file names the crate in more than one spelling")
	errDuplicateKey     = errors.New("a key appears twice in one object")
	errNotObject        = errors.New("a value is not a JSON object")
	errTrailing         = errors.New("data follows the JSON object")
)

// line is one usable line of an index file.
type line struct {
	name      string // as the line writes it; its lower-case form is the name of the file
	vers      string // as the line writes it
	key       string // the key of vers under the version rule
	cksum     string // 64 lower-case hex digits; empty when the line states no valid checksum
	published time.Time
	external  bool
	raw       []byte // the line, byte for byte, without its line feed
}

// parseIndex reads the index file of the crate whose lower-case name is file. Every line is one JSON object for one
// version (registry-index.html, "JSON schema"). A line that mirror cannot read, that names another crate, or that
// has a schema version cargo does not read is left out, so it is never listed and never fetched. Two usable lines
// with one version key make the whole file unusable: the index must list a version once, and mirror could not say
// which of the two lines cargo takes. Usable lines that name the crate in two spellings, such as "Foo" and "foo",
// make it unusable too: cargo keeps them apart as two package names, and the policy would decide them as one
// package. It returns the usable lines and the number of non-empty lines.
func (a *Adapter) parseIndex(raw []byte, file string) ([]line, int, error) {
	var out []line
	keys := make(map[string]bool)
	listed := 0
	for len(raw) > 0 {
		var b []byte
		b, raw, _ = bytes.Cut(raw, []byte{'\n'})
		if len(bytes.TrimSpace(b)) == 0 {
			continue
		}
		listed++
		if listed > maxLines {
			return nil, 0, ecosystem.Errorf(ecosystem.CodeSizeLimit, "the upstream index file of crate %s has "+
				"more than %d lines", file, maxLines)
		}
		if len(b) > maxLineBytes {
			return nil, 0, ecosystem.Errorf(ecosystem.CodeSizeLimit, "a line of the upstream index file of crate "+
				"%s is larger than %d bytes", file, maxLineBytes)
		}
		l, ok := a.parseLine(b, file)
		if !ok {
			continue
		}
		if keys[l.key] {
			return nil, 0, errDuplicateVersion
		}
		if len(out) > 0 && l.name != out[0].name {
			return nil, 0, errSpellings
		}
		keys[l.key] = true
		out = append(out, l)
	}
	return out, listed, nil
}

// parseLine reads one line. It must be valid UTF-8, one JSON object with no key twice, a "name" whose lower-case
// form is file, a "vers" the version rule takes, and a "v" of 1 or 2 when it has one. cargo reads a line with a
// derived serde structure, which refuses a duplicate field and matches field names in their exact case; mirror
// reads the same way.
func (a *Adapter) parseLine(b []byte, file string) (line, bool) {
	if !utf8.Valid(b) {
		return line{}, false
	}
	m, err := readObject(b)
	if err != nil {
		return line{}, false
	}
	name, ok1 := str(m["name"])
	vers, ok2 := str(m["vers"])
	if !ok1 || !ok2 || !checkName(name) || strings.ToLower(name) != file || !versionChars(vers) ||
		!schemaKnown(m["v"]) {
		return line{}, false
	}
	key, err := a.versionKey(vers)
	if err != nil || key == "" {
		return line{}, false
	}
	return line{
		name:      name,
		vers:      vers,
		key:       key,
		cksum:     cksumOf(m["cksum"]),
		published: pubtime(m["pubtime"]),
		external:  externalSources(m["deps"]),
		raw:       b,
	}, true
}

// schemaKnown reports a schema version that cargo reads: absent means 1, and 2 adds "features2". cargo ignores a
// line with a higher "v" (registry-index.html, "JSON schema"), so mirror lists none: it does not know what such a
// line means.
func schemaKnown(raw json.RawMessage) bool {
	switch string(bytes.TrimSpace(raw)) {
	case "", "1", "2":
		return true
	}
	return false
}

// cksumOf reads "cksum", the sha256 of the .crate file. cargo compares it with the lower-case hex digest of the
// file it downloaded, so any other form never matches and gives no hash.
func cksumOf(raw json.RawMessage) string {
	s, ok := str(raw)
	if !ok || len(s) != sha256HexLen {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) && (s[i] < 'a' || s[i] > 'f') {
			return ""
		}
	}
	return s
}

// pubtimeFormat is the only form of "pubtime": "yyyy-mm-ddThh:mm:ssZ", no fractional seconds, always "Z"
// (registry-index.html, "JSON schema").
var pubtimeFormat = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// pubtime reads "pubtime", the publish time of the version. The field is optional; a missing or malformed value is
// zero, and the policy blocks the version with publish-time-missing.
func pubtime(raw json.RawMessage) time.Time {
	s, ok := str(raw)
	if !ok || !pubtimeFormat.MatchString(s) {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// externalSources reports a version with a dependency from another registry: a dependency whose "registry" is not
// absent or null (registry-index.html, "JSON schema"). cargo fetches such a crate from that registry, not through
// mirror. A development dependency is not counted: development dependencies "are not propagated to other packages
// which depend on this package" (https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html). A "deps"
// that is not a list of objects counts too: mirror cannot say what cargo makes of it. This is the one form of
// decision 0044 that the index expresses: it has no field for a git or a path dependency, and cargo writes the
// registry version in place of one when it publishes.
func externalSources(raw json.RawMessage) bool {
	if isNull(raw) {
		return false
	}
	var deps []map[string]json.RawMessage
	if json.Unmarshal(raw, &deps) != nil {
		return true
	}
	for _, d := range deps {
		if d == nil {
			return true
		}
		if isNull(d["registry"]) {
			continue
		}
		if kind, ok := str(d["kind"]); ok && kind == "dev" {
			continue
		}
		return true
	}
	return false
}

// readObject reads one JSON object into a map and refuses a key that appears twice and data after the object.
func readObject(b []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errNotObject
	}
	m := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string) // inside an object, Token returns each key as a string
		if _, seen := m[key]; seen {
			return nil, errDuplicateKey
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		m[key] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errTrailing
	}
	return m, nil
}

func isNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

// str decodes a JSON string.
func str(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	return s, json.Unmarshal(raw, &s) == nil
}
