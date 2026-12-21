// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// The armor lines of a clearsigned InRelease (RFC 4880, section 7: the cleartext signature framework).
const (
	armorSigned    = "-----BEGIN PGP SIGNED MESSAGE-----"
	armorSignature = "-----BEGIN PGP SIGNATURE-----"
)

var (
	errRelease      = errors.New("the Release file is not one stanza of fields")
	errArmor        = errors.New("the InRelease file is not a clearsigned message")
	errField        = errors.New("the Release file names a field twice")
	errEntry        = errors.New("a checksum line of the Release file is not \"<hex> <size> <path>\"")
	errEntries      = errors.New("the Release file lists more files than mirror reads")
	errDate         = errors.New("the Date or Valid-Until of the Release file is not a date in UTC")
	errListedTwice  = errors.New("a checksum field of the Release file lists a path twice")
	errReleaseLines = errors.New("the Release file has a line longer than mirror reads")
)

// entry is a file that a Release file lists: its sha256 and sha512 in lower-case hex, empty when the Release file
// states none, and its size.
type entry struct {
	sha256, sha512 string
	size           int64
}

// release is what the adapter reads from a Release file: the files it lists, relative to its folder, and the end
// of its validity. A Release file that lists no file with a sha256 or a sha512 has no entries; the per-component
// Release files of Debian are of that kind.
type release struct {
	entries map[string]entry
	// date and validUntil are zero when the Release file has no such field.
	date, validUntil time.Time
	// acquireByHash is the field Acquire-By-Hash: the indexes are also at their by-hash locations.
	acquireByHash bool
	// byHash holds the paths of the entries by their sha256 and sha512, for the by-hash locations.
	byHash map[string][]string
}

// parseRelease reads a Release file or the signed text of an InRelease file (Debian repository format, "Release
// files"; Debian Policy 5.1). The signature is not checked: the client checks it with its own keys.
func parseRelease(raw []byte) (release, error) {
	text := raw
	if bytes.HasPrefix(raw, []byte(armorSigned)) {
		var err error
		if text, err = cleartext(raw); err != nil {
			return release{}, err
		}
	}
	fields, err := releaseFields(string(text))
	if err != nil {
		return release{}, err
	}
	rel := release{entries: map[string]entry{}, byHash: map[string][]string{}}
	for _, alg := range []string{"sha256", "sha512"} {
		if err := rel.addSums(alg, fields[alg]); err != nil {
			return release{}, err
		}
	}
	for name, t := range map[string]*time.Time{"date": &rel.date, "valid-until": &rel.validUntil} {
		if v, ok := fields[name]; ok {
			if *t, err = parseDate(strings.TrimSpace(v)); err != nil {
				return release{}, err
			}
		}
	}
	rel.acquireByHash = strings.EqualFold(strings.TrimSpace(fields["acquire-by-hash"]), "yes")
	return rel, nil
}

// cleartext returns the signed text of a clearsigned message: the lines after the armor header and the empty line
// that ends the hash headers, up to the signature, with the dash escaping removed (RFC 4880, section 7.1). A
// message without a signature is refused.
func cleartext(raw []byte) ([]byte, error) {
	lines := strings.Split(string(raw), "\n")
	i := 1
	for i < len(lines) && strings.TrimRight(lines[i], "\r") != "" {
		i++
	}
	var out strings.Builder
	for _, line := range lines[min(i+1, len(lines)):] {
		line = strings.TrimRight(line, "\r")
		if line == armorSignature {
			return []byte(out.String()), nil
		}
		out.WriteString(strings.TrimPrefix(line, "- "))
		out.WriteByte('\n')
	}
	return nil, errArmor
}

// releaseFields splits one stanza into its fields, by lower-case name; a continuation line, which starts with a
// space or a tab, adds a line to the value. A field named twice, a line without a colon, a second stanza, and a
// line longer than maxReleaseLine are refused.
func releaseFields(text string) (map[string]string, error) {
	fields := map[string]string{}
	var name string
	var value strings.Builder
	flush := func() {
		if name != "" {
			fields[name] = value.String()
		}
	}
	ended := false
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		if len(line) > maxReleaseLine {
			return nil, errReleaseLines
		}
		switch {
		case strings.TrimSpace(line) == "":
			ended = name != ""
			continue
		case ended:
			return nil, errRelease
		case line[0] == ' ' || line[0] == '\t':
			if name == "" {
				return nil, errRelease
			}
			value.WriteString("\n" + strings.TrimSpace(line))
			continue
		}
		flush()
		key, v, ok := strings.Cut(line, ":")
		if !ok || key == "" {
			return nil, errRelease
		}
		name = strings.ToLower(key)
		if _, dup := fields[name]; dup {
			return nil, errField
		}
		value.Reset()
		value.WriteString(strings.TrimSpace(v))
	}
	flush()
	if len(fields) == 0 {
		return nil, errRelease
	}
	return fields, nil
}

// addSums reads the lines "<hex> <size> <path>" of the checksum field of alg. A path that is not a clean relative
// path is left out: the adapter only compares it with the path a client asked for.
func (rel *release) addSums(alg, value string) error {
	hexLen := 64
	if alg == "sha512" {
		hexLen = 128
	}
	seen := map[string]bool{}
	for line := range strings.Lines(value) {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		if len(parts) != 3 || len(parts[0]) != hexLen || !isHex(parts[0]) {
			return errEntry
		}
		// Two checksums for one path leave open which one the client checks; the Release file is refused.
		if seen[parts[2]] {
			return errListedTwice
		}
		seen[parts[2]] = true
		size, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || size < 0 {
			return errEntry
		}
		if distro.CheckPath(parts[2]) != nil {
			continue
		}
		e, ok := rel.entries[parts[2]]
		if !ok && len(rel.entries) >= maxReleaseEntries {
			return errEntries
		}
		e.size = size
		if alg == "sha256" {
			e.sha256 = parts[0]
		} else {
			e.sha512 = parts[0]
		}
		rel.entries[parts[2]] = e
		rel.byHash[parts[0]] = append(rel.byHash[parts[0]], parts[2])
	}
	return nil
}

// utcZones are the zones a date of a Release file may name. The Debian repository format writes Date and
// Valid-Until in UTC only; time.Parse would take any other abbreviation as an unknown zone at offset 0.
var utcZones = map[string]bool{"UTC": true, "GMT": true, "Z": true, "+0000": true}

// parseDate reads a date of a Release file: the date of debian/changelog, "Mon, 2 Jan 2006 15:04:05", with one of
// utcZones.
func parseDate(s string) (time.Time, error) {
	i := strings.LastIndexByte(s, ' ')
	if i < 0 || !utcZones[s[i+1:]] {
		return time.Time{}, errDate
	}
	t, err := time.Parse("Mon, _2 Jan 2006 15:04:05", strings.TrimSpace(s[:i]))
	if err != nil {
		return time.Time{}, errDate
	}
	return t, nil
}

// isHex reports whether s holds lower-case hex digits only.
func isHex(s string) bool {
	return strings.Trim(s, "0123456789abcdef") == ""
}

// hashes returns the checksums of e for the core, sha256 and sha512 where the Release file states them.
func (e entry) hashes() []ecosystem.Hash {
	var out []ecosystem.Hash
	if e.sha256 != "" {
		out = append(out, ecosystem.Hash{Algorithm: HashSHA256, Value: e.sha256})
	}
	if e.sha512 != "" {
		out = append(out, ecosystem.Hash{Algorithm: HashSHA512, Value: e.sha512})
	}
	return out
}
