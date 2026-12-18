// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Limits on the package document. The registry API sets none.
const (
	// maxDocBytes: the registry documentation says that some full documents are over 10 MB
	// (https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md). A limit of 100 MB on the
	// registry side was reported in 2026 and is unverified. 128 MiB is above both. Starting value.
	maxDocBytes = 128 << 20
	// maxVersions bounds the versions of one document. Starting value.
	maxVersions = 100000
	// maxTimes bounds the entries of "time", which keeps the times of removed versions too. Starting value.
	maxTimes = 2 * maxVersions
	// maxURLLen bounds dist.tarball. Starting value.
	maxURLLen = 4096
)

// sha512Size is the length of a SHA-512 digest (FIPS 180-4).
const sha512Size = 64

var (
	errNotObject = errors.New("a value is not a JSON object")
	errDuplicate = errors.New("a key appears twice in one object")
	errTrailing  = errors.New("data follows the JSON object")
)

// walkObject reads one JSON object from dec and calls fn after each key; fn reads the value from dec. A key that
// appears twice is an error: JSON leaves the meaning open (RFC 8259, section 4), and mirror must read the document
// as the client reads it. Keys are compared byte for byte, as JavaScript compares them.
func walkObject(dec *json.Decoder, fn func(key string) error) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errNotObject
	}
	seen := make(map[string]bool)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string) // inside an object, Token returns each key as a string
		if seen[key] {
			return errDuplicate
		}
		seen[key] = true
		if err := fn(key); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

// walkDoc walks the members of a package document and checks that nothing follows it.
func walkDoc(raw []byte, fn func(dec *json.Decoder, key string) error) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := walkObject(dec, func(key string) error { return fn(dec, key) }); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errTrailing
	}
	return nil
}

// skip reads one value from dec and drops it.
func skip(dec *json.Decoder) error {
	var v json.RawMessage
	return dec.Decode(&v)
}

// doc is what Metadata reads from a package document.
type doc struct {
	versions []ecosystem.Version // the usable versions, in document order
	rejected map[string]bool     // listed versions that are not usable
	listed   int                 // every key of "versions"
}

// parseDoc reads a full package document of the package name. The document must be one JSON object whose "name"
// is name. A version is usable when its key is a canonical version and its object has the same "name" and
// "version" and a dist.tarball URL; mirror lists no other version. Its publish time is time[version], its hash
// the sha512 of dist.integrity.
func parseDoc(raw []byte, name string) (doc, error) {
	d := doc{rejected: make(map[string]bool)}
	times := make(map[string]string)
	nameOK := false
	err := walkDoc(raw, func(dec *json.Decoder, key string) error {
		switch key {
		case "name":
			var v json.RawMessage
			if err := dec.Decode(&v); err != nil {
				return err
			}
			s, ok := str(v)
			nameOK = ok && s == name
			return nil
		case "versions":
			return walkObject(dec, func(ver string) error { return d.addVersion(dec, name, ver) })
		case "time":
			return readTimes(dec, times)
		}
		return skip(dec)
	})
	if err != nil {
		return doc{}, err
	}
	if !nameOK {
		return doc{}, errors.New("the document does not name the package that was asked for")
	}
	for i := range d.versions {
		d.versions[i].Published = parseTime(times[d.versions[i].Version])
	}
	return d, nil
}

// addVersion reads one member of "versions".
func (d *doc) addVersion(dec *json.Decoder, name, key string) error {
	d.listed++
	if d.listed > maxVersions {
		return ecosystem.Errorf(ecosystem.CodeSizeLimit, "the upstream lists more than %d versions of %s",
			maxVersions, name)
	}
	var v json.RawMessage
	if err := dec.Decode(&v); err != nil {
		return err
	}
	ver, ok := readVersion(v, name, key)
	if !ok {
		d.rejected[key] = true
		return nil
	}
	d.versions = append(d.versions, ver)
	return nil
}

// readTimes reads "time": every member whose value is a string.
func readTimes(dec *json.Decoder, times map[string]string) error {
	return walkObject(dec, func(key string) error {
		if len(times) == maxTimes {
			return ecosystem.Errorf(ecosystem.CodeSizeLimit, "the upstream lists more than %d times", maxTimes)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if s, ok := str(v); ok {
			times[key] = s
		}
		return nil
	})
}

// parseTime parses a publish time. The registry writes ISO 8601 in UTC with milliseconds, such as
// "2026-08-08T20:00:55.454Z". Any other form gives the zero time, and the policy blocks the version with
// publish-time-missing.
func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// readVersion reads the facts of one version object. Objects are read into maps, so a key matches only in its
// exact case, as in JavaScript; encoding/json would match a struct field in any case.
func readVersion(raw json.RawMessage, name, key string) (ecosystem.Version, bool) {
	if _, ok := parseVersion(key); !ok {
		return ecosystem.Version{}, false
	}
	m, ok := object(raw)
	if !ok {
		return ecosystem.Version{}, false
	}
	if s, ok := str(m["version"]); !ok || s != key {
		return ecosystem.Version{}, false
	}
	if s, ok := str(m["name"]); !ok || s != name {
		return ecosystem.Version{}, false
	}
	dist, ok := object(m["dist"])
	if !ok {
		return ecosystem.Version{}, false
	}
	tarball, ok := str(dist["tarball"])
	if !ok || !validTarballURL(tarball) {
		return ecosystem.Version{}, false
	}
	file := ecosystem.File{Path: tarballPath(name, key), Source: tarball}
	if integrity, ok := str(dist["integrity"]); ok {
		if h, ok := sha512Of(integrity); ok {
			file.Hashes = []ecosystem.Hash{{Algorithm: HashSHA512, Value: h}}
		}
	}
	return ecosystem.Version{
		Package:         name,
		Version:         key,
		Files:           []ecosystem.File{file},
		InstallScript:   installScript(m),
		ExternalSources: externalSources(m),
	}, true
}

// installScript reports the install script flag: the version runs code at install that the policy should see.
// That is a lifecycle script, a bundled dependency, or code that npm fetches without mirror (externalSources).
// npm builds every bundled package, which runs its install scripts, and mirror never sees the metadata of a
// bundled package (@npmcli/arborist 9.7.0, lib/arborist/rebuild.js, rebuildBundle).
func installScript(m map[string]json.RawMessage) bool {
	return lifecycleScripts(m) || truthy(m["bundleDependencies"]) || truthy(m["bundledDependencies"]) ||
		externalSources(m)
}

// lifecycleScripts reports the scripts of the version itself: npm runs the preinstall, install, and postinstall
// scripts of a package from the registry, and takes hasInstallScript as the same flag (@npmcli/arborist 9.7.0,
// lib/node.js, hasInstallScript). The values count as in JavaScript: an empty string is false. gypfile true marks
// a package that npm builds with node-gyp at install (lib/arborist/rebuild.js).
func lifecycleScripts(m map[string]json.RawMessage) bool {
	if truthy(m["hasInstallScript"]) || truthy(m["gypfile"]) {
		return true
	}
	scripts, ok := object(m["scripts"])
	return ok && (truthy(scripts["preinstall"]) || truthy(scripts["install"]) || truthy(scripts["postinstall"]))
}

// truthy reports whether a JSON value is true in JavaScript: not absent, null, false, "", or a zero number.
func truthy(v json.RawMessage) bool {
	v = bytes.TrimSpace(v)
	if len(v) == 0 {
		return false
	}
	switch v[0] {
	case 'n', 'f':
		return false
	case '"':
		s, _ := str(v)
		return s != ""
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		f, _ := strconv.ParseFloat(string(v), 64) // a value too large for float64 gives an infinity, not zero
		return f != 0
	}
	return true
}

// sha512Of returns the SHA-512 of an integrity value in lower-case hex. The value is a list of hashes separated by
// white space, each "<algorithm>-<base64>" (https://www.w3.org/TR/SRI/#the-integrity-attribute). Entries of other
// algorithms are skipped. Two different sha512 entries, an entry with options, or one that is not a base64 SHA-512
// make the whole value unusable.
func sha512Of(integrity string) (string, bool) {
	found := ""
	for _, entry := range strings.Fields(integrity) {
		algo, value, _ := strings.Cut(entry, "-")
		if algo != "sha512" {
			continue
		}
		if len(value) != base64.StdEncoding.EncodedLen(sha512Size) {
			return "", false
		}
		sum, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(sum) != sha512Size {
			return "", false
		}
		h := hex.EncodeToString(sum)
		if found != "" && found != h {
			return "", false
		}
		found = h
	}
	return found, found != ""
}

// validTarballURL accepts an absolute http or https URL of printable ASCII with a host and without user
// information or fragment. The upstream client checks the address before it connects.
func validTarballURL(s string) bool {
	if len(s) > maxURLLen || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.Opaque == "" &&
		u.User == nil && u.Fragment == "" && !strings.HasSuffix(s, "#")
}

// object decodes a JSON object into a map. Anything else, null included, is not an object.
func object(v json.RawMessage) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if len(v) == 0 || json.Unmarshal(v, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

// str decodes a JSON string.
func str(v json.RawMessage) (string, bool) {
	v = bytes.TrimSpace(v)
	if len(v) == 0 || v[0] != '"' {
		return "", false
	}
	var s string
	return s, json.Unmarshal(v, &s) == nil
}
