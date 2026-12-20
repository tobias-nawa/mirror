// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"errors"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Limits on a request path.
const (
	// maxNameLen: crates.io takes names "under a specific length (max 64)"
	// (https://doc.rust-lang.org/cargo/reference/registry-index.html, "Name restrictions").
	maxNameLen = 64
	// maxVersionLen is the limit of version.SemVerKey, which the core passes as the version rule.
	maxVersionLen = 256
	// maxPathLen bounds the longest path: "crates/", a name, "/", a version, and "/download".
	maxPathLen = len(downloadPrefix) + maxNameLen + 1 + maxVersionLen + len(downloadSuffix)
)

// The fixed paths. "config.json" is where cargo reads the registry configuration first (registry-index.html,
// "Sparse authentication"). Downloads get a prefix of six characters, so no download path is an index path, whose
// first segment has one or two characters.
const (
	configPath     = "config.json"
	downloadPrefix = "crates/"
	downloadSuffix = "/download"
)

// endpoint is one kind of request.
type endpoint int

const (
	epConfig endpoint = iota + 1
	epIndex
	epDownload
)

// target is a parsed request path.
type target struct {
	ep      endpoint
	name    string // the crate name as the path writes it: lower case for an index file
	version string // the version of a download
}

// path is the request path of t, built from the checked values.
func (t target) path() string {
	switch t.ep {
	case epConfig:
		return configPath
	case epIndex:
		return indexPath(t.name)
	}
	return downloadPath(t.name, t.version)
}

// Parse maps a request path to a request. cargo reads an index with GET only; HEAD is the same request without a
// body. The web API (publish, yank, owners, search) has other paths and methods, which a mirror does not answer.
func (a *Adapter) Parse(method, path, accept string) (ecosystem.Request, error) {
	if method != "GET" && method != "HEAD" {
		return ecosystem.Request{}, notFound("a Cargo index answers GET and HEAD only")
	}
	t, pkg, err := a.parsePath(path)
	if err != nil {
		return ecosystem.Request{}, err
	}
	switch t.ep {
	case epConfig:
		return ecosystem.Request{Kind: ecosystem.KindMetadata, Path: path, Form: MediaJSON}, nil
	case epIndex:
		return ecosystem.Request{Kind: ecosystem.KindMetadata, Package: pkg, Path: path, Form: MediaIndex}, nil
	}
	return ecosystem.Request{Kind: ecosystem.KindFile, Package: pkg, Version: t.version, Path: path}, nil
}

// parsePath splits and checks a path, and returns the normalized crate name with it.
func (a *Adapter) parsePath(path string) (target, string, error) {
	if len(path) > maxPathLen {
		return target{}, "", notFound("the path is longer than %d bytes", maxPathLen)
	}
	if path == configPath {
		return target{ep: epConfig}, "", nil
	}
	var t target
	if rest, ok := strings.CutPrefix(path, downloadPrefix); ok {
		name, version, ok := parseDownload(rest)
		if !ok {
			return target{}, "", notFound("a download path is crates/<name>/<version>/download")
		}
		if _, err := a.versionKey(version); err != nil {
			return target{}, "", notFound("the download path does not hold a SemVer version")
		}
		t = target{ep: epDownload, name: name, version: version}
	} else {
		name := path[strings.LastIndexByte(path, '/')+1:]
		if !checkName(name) || name != strings.ToLower(name) || indexPath(name) != path {
			return target{}, "", notFound("the path is neither config.json nor the index file of a crate " +
				"nor a crate download")
		}
		t = target{ep: epIndex, name: name}
	}
	pkg, err := a.normalize(t.name)
	if err != nil || pkg == "" {
		return target{}, "", notFound("the crate name is refused by the name rule of the policy")
	}
	return t, pkg, nil
}

// parseDownload splits "<name>/<version>/download". The version holds only the characters of a SemVer version
// (https://semver.org/#backusnaur-form-grammar-for-valid-semver-versions), whatever rule the core passes.
func parseDownload(rest string) (name, version string, ok bool) {
	rest, ok = strings.CutSuffix(rest, downloadSuffix)
	if !ok {
		return "", "", false
	}
	name, version, ok = strings.Cut(rest, "/")
	if !ok || !checkName(name) || !versionChars(version) {
		return "", "", false
	}
	return name, version, true
}

// checkName checks a crate name with the rules of crates.io (registry-index.html, "Name restrictions"): ASCII
// letters, digits, "-", and "_", a letter first, and at most 64 characters. Cargo itself allows any alphanumeric
// character, so another registry may hold a name that mirror refuses; such a crate is not served.
func checkName(name string) bool {
	if name == "" || len(name) > maxNameLen || !isLetter(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isLetter(c) && !isDigit(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// versionChars reports a non-empty string of ASCII letters, digits, ".", "-", and "+", at most maxVersionLen
// bytes.
func versionChars(v string) bool {
	if v == "" || len(v) > maxVersionLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !isLetter(c) && !isDigit(c) && c != '.' && c != '-' && c != '+' {
			return false
		}
	}
	return true
}

func isLetter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// prefix is the directory of the index file of name (registry-index.html, "Index files"): "1" and "2" for names
// of one and two characters, "3/<first character>" for three, and "<first two>/<third and fourth>" for longer
// names. A checked name is ASCII, so a byte is a character.
func prefix(name string) string {
	switch len(name) {
	case 1:
		return "1"
	case 2:
		return "2"
	case 3:
		return "3/" + name[:1]
	}
	return name[:2] + "/" + name[2:4]
}

// indexPath is the path of the index file of a crate: the name in lower case below its prefix. cargo asks for the
// lower-case path whatever the case of the name in Cargo.toml.
func indexPath(name string) string {
	lower := strings.ToLower(name)
	return prefix(lower) + "/" + lower
}

// downloadPath is the path where cargo asks mirror for a crate file, after mirror's config.json.
func downloadPath(name, version string) string {
	return downloadPrefix + name + "/" + version + downloadSuffix
}

// reparse parses the path of a request that Parse returned. The adapter trusts no other field of it.
func (a *Adapter) reparse(req ecosystem.Request) (target, error) {
	t, pkg, err := a.parsePath(req.Path)
	if err != nil {
		return target{}, err
	}
	if pkg != req.Package || t.version != req.Version {
		return target{}, errors.New("cargo: the request does not match its path")
	}
	return t, nil
}
