// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import "strings"

// maxMirrorName is the longest mirror name: 63 characters (docs/use/config-reference.md, "Mirrors").
const maxMirrorName = 63

// splitPath splits /<type>/<mirror>/<rest> of a decoded URL path. rest may be empty or hold more slashes; the
// adapter parses it. A path with fewer than three slashes is no package request.
func splitPath(p string) (typ, mirror, rest string, ok bool) {
	p, ok = strings.CutPrefix(p, "/")
	if !ok {
		return "", "", "", false
	}
	typ, p, ok = strings.Cut(p, "/")
	if !ok {
		return "", "", "", false
	}
	mirror, rest, ok = strings.Cut(p, "/")
	if !ok {
		return "", "", "", false
	}
	return typ, mirror, rest, true
}

// validType reports whether s can be the type of an adapter: lower-case ASCII letters and digits, as the package
// types of docs/use/config-reference.md are.
func validType(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !lowerOrDigit(s[i]) {
			return false
		}
	}
	return true
}

// validMirrorName reports whether s is a mirror name: 1 to 63 characters, a to z, 0 to 9, and "-", with no "-" at
// the start or the end (docs/use/config-reference.md, "Mirrors").
func validMirrorName(s string) bool {
	if s == "" || len(s) > maxMirrorName || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !lowerOrDigit(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

func lowerOrDigit(c byte) bool {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9'
}

// joinValues combines the lines of one header field into one value (RFC 9110, section 5.3).
func joinValues(v []string) string {
	return strings.Join(v, ", ")
}
