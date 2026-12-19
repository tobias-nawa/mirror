// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"strconv"
	"strings"
)

// maxNameLen is the longest name with its scope (https://docs.npmjs.com/cli/configuring-npm/package-json#name).
// Older packages may be longer, but internal/policy refuses such a name, so the adapter refuses it first.
const maxNameLen = 214

// maxPathLen bounds a request path: a name, "/-/", the name again, "-", a version of up to 256 bytes, and ".tgz".
const maxPathLen = 2*maxNameLen + maxVersionLen + 16

// checkName checks a package name with the rules that validate-npm-package-name 7.0.2 applies to old packages
// (lib/index.js, validForOldPackages): not empty, no leading ".", "-", or "_", not "node_modules" or "favicon.ico",
// and only the characters that encodeURIComponent leaves as they are, except the one "/" of a scoped name, whose
// scope and name are not empty and do not start with ".". validate-npm-package-name allows a scope such as ".."
// for old packages; mirror refuses it, so no name holds a path element "." or "..". Capital letters stay: older packages have
// them, and the registry keeps such a name apart from its lower-case form.
func checkName(name string) bool {
	if name == "" || len(name) > maxNameLen {
		return false
	}
	switch name[0] {
	case '.', '-', '_':
		return false
	}
	if l := strings.ToLower(name); l == "node_modules" || l == "favicon.ico" {
		return false
	}
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		scope, pkg, found := strings.Cut(rest, "/")
		return found && scope != "" && pkg != "" && scope[0] != '.' && pkg[0] != '.' && uriSafe(scope) &&
			uriSafe(pkg)
	}
	return uriSafe(name)
}

// uriSafe reports whether encodeURIComponent leaves s unchanged: ASCII letters, digits, and - _ . ! ~ * ' ( )
// (ECMA-262, section 19.2.6.5).
func uriSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' {
			continue
		}
		if !strings.ContainsRune("-_.!~*'()", rune(c)) {
			return false
		}
	}
	return true
}

// target is a parsed request path.
type target struct {
	name    string // the package name, with its scope
	version string // empty for the package document
}

// parsePath parses the path of a package document, "<name>" or "@<scope>/<name>", or of a tarball,
// "<name>/-/<name>-<version>.tgz", where the file name holds the name without its scope. The core decodes the path,
// so the "@scope%2fname" that npm sends (npm-package-arg 13.0.2, escapedName) arrives as "@scope/name".
func parsePath(path string) (target, error) {
	if len(path) > maxPathLen {
		return target{}, notFound("the path is longer than %d bytes", maxPathLen)
	}
	segs := strings.Split(path, "/")
	n := 1
	if strings.HasPrefix(path, "@") {
		n = 2
	}
	if len(segs) < n {
		return target{}, notFound("the path is not a package name")
	}
	t := target{name: strings.Join(segs[:n], "/")}
	if !checkName(t.name) {
		return target{}, notFound("%s is not a valid npm package name", strconv.Quote(t.name))
	}
	switch {
	case len(segs) == n:
		return t, nil
	case len(segs) != n+2 || segs[n] != "-":
		return target{}, notFound("the path is neither a package document nor a tarball of the npm registry")
	}
	file, ok := strings.CutPrefix(segs[n+1], segs[n-1]+"-")
	if !ok {
		return target{}, notFound("the tarball name does not start with the package name")
	}
	ver, ok := strings.CutSuffix(file, ".tgz")
	if _, valid := parseVersion(ver); !ok || !valid {
		return target{}, notFound("the tarball name does not end with a version such as 1.2.3 and .tgz")
	}
	t.version = ver
	return t, nil
}

// tarballPath is the path where a client asks mirror for the tarball of a version.
func tarballPath(name, version string) string {
	return name + "/-/" + name[strings.LastIndexByte(name, '/')+1:] + "-" + version + ".tgz"
}

// source is the upstream path of the package document of a checked name. The registry takes a scoped name with
// the "/" encoded as "%2f", as npm sends it (npm-package-arg 13.0.2, escapedName). The other characters of a checked
// name need no encoding in a path (RFC 3986, section 3.3).
func source(name string) string {
	return strings.Replace(name, "/", "%2f", 1)
}

// Accept header values (https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md).
const (
	mediaAbbreviated = "application/vnd.npm.install-v1+json"
	mediaFull        = "application/json"
)

// formOf returns the form a client asks for. npm sends "application/vnd.npm.install-v1+json; q=1.0,
// application/json; q=0.8, */*" for an install and "application/json" when it needs the full document
// (pacote 21.5.0, lib/registry.js). The abbreviated form wins when its quality is at least that of the full form; a
// header that names neither gets the full form, as the registry answers a request without an Accept header.
func formOf(accept string) string {
	qAbbr, qFull, qWild := 0.0, -1.0, 0.0
	for _, part := range strings.Split(accept, ",") {
		media, params, _ := strings.Cut(part, ";")
		q := quality(params)
		switch strings.ToLower(strings.TrimSpace(media)) {
		case mediaAbbreviated:
			qAbbr = q
		case mediaFull:
			qFull = q
		case "application/*", "*/*":
			qWild = max(qWild, q)
		}
	}
	if qFull < 0 {
		qFull = qWild
	}
	if qAbbr > 0 && qAbbr >= qFull {
		return FormAbbreviated
	}
	return FormFull
}

// quality reads the q parameter of one media range (RFC 9110, section 12.4.2). A missing or invalid q is 1.
func quality(params string) float64 {
	for _, p := range strings.Split(params, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || !(q >= 0 && q <= 1) {
			return 1
		}
		return q
	}
	return 1
}
