// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits on the upstream project page. The specification sets none.
const (
	// maxPageBytes: pypi.org sent 2641064 bytes for the JSON page of botocore, 5028 files, on 2026-12-18. 32 MiB
	// is 12 times that. Starting value.
	maxPageBytes = 32 << 20
	// maxFiles is ten times the 5028 files of botocore. Starting value.
	maxFiles = 50000
	// maxURLLen: the longest file URL on the pages of requests and botocore had 145 bytes on 2026-12-18.
	// Starting value.
	maxURLLen = 2048
	// maxRequiresPythonLen: the longest requires-python on the page of requests had 69 bytes. Starting value.
	maxRequiresPythonLen = 256
	// maxReasonLen bounds the yank reason that pip prints. Starting value.
	maxReasonLen = 512
	// sha256HexLen is the length of a hex sha256 digest.
	sha256HexLen = 64
)

// distFile is one file of the upstream project page, checked. Every string in it is safe to write into a URL, an
// HTML attribute, or a JSON string after the usual escaping.
type distFile struct {
	filename       string
	version        string // the normal form of the version of the first file with the same key
	key            string // the PEP 440 key of the version
	source         string // where the core fetches the file
	sha256         string // lower-case hex; empty when the upstream states no valid sha256
	requiresPython string // empty when the upstream states none
	metadataSHA256 string // the sha256 of the core metadata file; empty when mirror does not offer it
	yanked         bool
	yankedReason   string
	size           int64     // -1 when the upstream states no valid size
	uploaded       time.Time // zero when the upstream states no valid upload-time
}

var (
	errNotObject  = errors.New("the document is not a JSON object")
	errAPIVersion = errors.New("meta.api-version is not 1.x")
	errName       = errors.New("name does not name the project that was asked for")
	errFiles      = errors.New("files is not a list of objects")
	errDuplicate  = errors.New("a file name is listed twice")
	errTooMany    = errors.New("the page lists more files than the limit")
)

// apiVersion1 matches a version 1.x of the simple API. A client must refuse a later major version
// (https://packaging.python.org/en/latest/specifications/simple-repository-api/, "Versioning PyPI's Simple API").
var apiVersion1 = regexp.MustCompile(`^1\.[0-9]{1,4}$`)

// parsePage reads the JSON form of a project page (PEP 691 and PEP 700). A file entry that mirror cannot check is
// left out, so it is never listed and never fetched; a broken document is an error.
func (a *Adapter) parsePage(data []byte, project string) ([]distFile, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return nil, errNotObject
	}
	var meta map[string]json.RawMessage
	var api, name string
	if json.Unmarshal(doc["meta"], &meta) != nil || json.Unmarshal(meta["api-version"], &api) != nil ||
		!apiVersion1.MatchString(api) {
		return nil, errAPIVersion
	}
	if json.Unmarshal(doc["name"], &name) != nil || !a.sameName(name, project) {
		return nil, errName
	}
	var entries []map[string]json.RawMessage
	if json.Unmarshal(doc["files"], &entries) != nil || entries == nil {
		return nil, errFiles
	}
	if len(entries) > maxFiles {
		return nil, errTooMany
	}
	files := make([]distFile, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		f, ok := a.parseEntry(project, e)
		if !ok {
			continue
		}
		if seen[f.filename] {
			return nil, errDuplicate
		}
		seen[f.filename] = true
		files = append(files, f)
	}
	nameVersions(files)
	return files, nil
}

// nameVersions gives every file of a key the normal form of the first one, so one version has one name.
func nameVersions(files []distFile) {
	first := make(map[string]string, len(files))
	for i, f := range files {
		if v, ok := first[f.key]; ok {
			files[i].version = v
		} else {
			first[f.key] = f.version
		}
	}
}

// parseEntry checks one file entry. It returns false for an entry that is left out: no valid file name of this
// project, no usable URL, or a requires-python that is not a plain specifier list.
func (a *Adapter) parseEntry(project string, e map[string]json.RawMessage) (distFile, bool) {
	var f distFile
	var rawURL string
	if json.Unmarshal(e["filename"], &f.filename) != nil || json.Unmarshal(e["url"], &rawURL) != nil {
		return distFile{}, false
	}
	v, err := a.fileVersion(project, f.filename)
	if err != nil {
		return distFile{}, false
	}
	f.version, f.key = v.normal, v.key
	src, ok := resolveSource(project, rawURL)
	if !ok {
		return distFile{}, false
	}
	f.source = src
	if f.requiresPython, ok = requiresPython(e["requires-python"]); !ok {
		return distFile{}, false
	}
	f.sha256 = sha256Of(e["hashes"])
	if !strings.Contains(src, "?") {
		meta := e["core-metadata"]
		if isNull(meta) {
			meta = e["dist-info-metadata"]
		}
		f.metadataSHA256 = sha256Of(meta)
	}
	f.yanked, f.yankedReason = yanked(e["yanked"])
	f.size = size(e["size"])
	f.uploaded = uploadTime(e["upload-time"])
	return f, true
}

func isNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

// resolveSource turns the URL of a file into a source for the core: an absolute http or https URL without its
// fragment, or a path relative to the upstream URL, which is the simple root that pip takes as --index-url. A
// relative URL is relative to the project page <project>/ below it (PEP 691, "JSON Serialization"). A URL with
// credentials, a host-relative or scheme-relative URL, and a relative URL that climbs more than one level above the
// simple root are refused: the adapter does not know where the simple root sits on its host.
func resolveSource(project, raw string) (string, bool) {
	if raw == "" || len(raw) > maxURLLen {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" {
		return "", false
	}
	u.Fragment, u.RawFragment = "", ""
	if u.IsAbs() {
		return absoluteSource(u)
	}
	return relativeSource(project, u)
}

func absoluteSource(u *url.URL) (string, bool) {
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "https" && scheme != "http") || u.Host == "" {
		return "", false
	}
	return u.String(), true
}

// relativeSource resolves a relative URL against the project page. It may reach the folder that holds the simple
// root, so a page that links ../../packages/<file> works, as it did against the upstream above simple/. The path
// must not hold an encoded ".", "/", or "\": path.Join does not decode them, so "%2e%2e/" passes the climb check
// here, and a server that decodes them later climbs out of the upstream path anyway. A raw "\" comes out of
// EscapedPath as "%5C".
func relativeSource(project string, u *url.URL) (string, bool) {
	if u.Host != "" || u.Path == "" || strings.HasPrefix(u.Path, "/") {
		return "", false
	}
	escaped := strings.ToLower(u.EscapedPath())
	if strings.Contains(escaped, "%2e") || strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") {
		return "", false
	}
	joined := path.Join(project, u.EscapedPath())
	inside := strings.TrimPrefix(joined, "../")
	if inside == "." || inside == ".." || strings.HasPrefix(inside, "../") {
		return "", false
	}
	if u.RawQuery != "" {
		joined += "?" + u.RawQuery
	}
	return joined, true
}

// sha256Of reads the sha256 from a hashes object, as in "hashes" and "core-metadata". Any other form, a value
// that is not 64 hex digits included, gives no hash.
func sha256Of(raw json.RawMessage) string {
	var hashes map[string]json.RawMessage
	var v string
	if json.Unmarshal(raw, &hashes) != nil || json.Unmarshal(hashes[HashSHA256], &v) != nil || len(v) != sha256HexLen {
		return ""
	}
	v = strings.ToLower(v)
	for i := 0; i < len(v); i++ {
		if !('0' <= v[i] && v[i] <= '9' || 'a' <= v[i] && v[i] <= 'f') {
			return ""
		}
	}
	return v
}

// requiresPython reads requires-python: absent or null is none; a string must hold only the characters of a
// version specifier list (https://packaging.python.org/en/latest/specifications/version-specifiers/), so no quote
// or angle bracket reaches HTML unescaped by mistake and no control character reaches a terminal.
func requiresPython(raw json.RawMessage) (string, bool) {
	if isNull(raw) {
		return "", true
	}
	var s string
	if json.Unmarshal(raw, &s) != nil || len(s) > maxRequiresPythonLen {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			strings.IndexByte(" .,*<>=!~+_-", c) >= 0) {
			return "", false
		}
	}
	return strings.TrimSpace(s), true
}

// yanked reads yanked as Python's truth value, as pip does (Link.from_json in pip/_internal/models/link.py, pip
// 26.0.1): absent, null, false, and "" are not yanked; a string is the reason; any other value is yanked without
// one. The reason keeps printable characters only, so a terminal control sequence cannot reach the output of pip.
func yanked(raw json.RawMessage) (bool, string) {
	if isNull(raw) {
		return false, ""
	}
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b, ""
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return true, ""
	}
	if s == "" {
		return false, ""
	}
	return true, printable(s, maxReasonLen)
}

// printable keeps the printable characters of s (unicode.IsPrint: no control, format, or bidirectional
// characters), turns every other character into a space, trims, and cuts the result to at most limit bytes.
func printable(s string, limit int) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > limit {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// size reads size: an integer from 0 up. Any other value is unknown, -1.
func size(raw json.RawMessage) int64 {
	n, err := strconv.ParseInt(string(bytes.TrimSpace(raw)), 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// uploadTimeFormat is the only form PEP 700 allows for upload-time: UTC, with "Z", and up to six digits of
// fractional seconds.
var uploadTimeFormat = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$`)

// uploadTime reads upload-time. A missing or malformed value is zero, and the policy blocks the file with
// publish-time-missing.
func uploadTime(raw json.RawMessage) time.Time {
	var s string
	if json.Unmarshal(raw, &s) != nil || !uploadTimeFormat.MatchString(s) {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
