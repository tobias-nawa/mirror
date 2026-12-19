// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"errors"
	"strings"
)

// maxPathLen bounds the request path after /go/<name>/. The Go reference sets no limit on a module path. 1024
// bytes is four times the longest DNS name (RFC 1035) plus room for the path. Starting value.
const maxPathLen = 1024

// windowsReserved are the names that the Go reference forbids as the part of a path element before its first dot,
// in any case (https://go.dev/ref/mod#go-mod-file-ident, "CON, com1, NuL, and so on"; the list is the one of
// https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file that the go command checks).
var windowsReserved = []string{
	"CON", "PRN", "AUX", "NUL",
	"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
	"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}

// checkModulePath checks a decoded module path against the rules for a path that the go command downloads
// (https://go.dev/ref/mod#go-mod-file-ident). It returns the major version suffix: "", "/vN", or for gopkg.in
// ".vN" with an optional "-unstable".
func checkModulePath(p string) (string, error) {
	if p == "" || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return "", errors.New("a module path has no leading or trailing slash and is not empty")
	}
	elems := strings.Split(p, "/")
	for _, e := range elems {
		if err := checkElem(e); err != nil {
			return "", err
		}
	}
	if err := checkFirstElem(elems[0]); err != nil {
		return "", err
	}
	major, ok := pathMajor(p)
	if !ok {
		return "", errors.New("the major version suffix of the module path is not valid")
	}
	return major, nil
}

// checkElem checks one path element: ASCII letters, digits, "-", ".", "_", "~"; no leading or trailing dot; no
// Windows reserved name and no Windows short name (a tilde and digits) before the first dot.
func checkElem(e string) error {
	if e == "" {
		return errors.New("a module path has no empty element")
	}
	for i := 0; i < len(e); i++ {
		if !pathChar(e[i]) {
			return errors.New("a module path has only ASCII letters, digits, and - . _ ~")
		}
	}
	if e[0] == '.' || e[len(e)-1] == '.' {
		return errors.New("a module path element does not start or end with a dot")
	}
	short, _, _ := strings.Cut(e, ".")
	for _, bad := range windowsReserved {
		if strings.EqualFold(short, bad) {
			return errors.New("a module path element is not a reserved file name on Windows")
		}
	}
	if i := strings.LastIndexByte(short, '~'); i >= 0 && i < len(short)-1 && allDigits(short[i+1:]) {
		return errors.New("a module path element does not end with a tilde and digits before its first dot")
	}
	return nil
}

// checkFirstElem checks the leading element, by convention a domain name: lower-case ASCII letters, digits, dots,
// and dashes, at least one dot, and no leading dash.
func checkFirstElem(e string) error {
	if e[0] == '-' || !strings.Contains(e, ".") {
		return errors.New("the first element of a module path is a domain name with a dot and no leading dash")
	}
	for i := 0; i < len(e); i++ {
		c := e[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '-') {
			return errors.New("the first element of a module path has only lower-case letters, digits, dots, " +
				"and dashes")
		}
	}
	return nil
}

func pathChar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// pathMajor returns the major version suffix of p. A final element "vN", where N is digits and dots, must have N
// without a leading zero, not 1, and without dots (https://go.dev/ref/mod#go-mod-file-ident). Any other final
// element has no suffix.
func pathMajor(p string) (string, bool) {
	if strings.HasPrefix(p, "gopkg.in/") {
		return gopkgInMajor(p)
	}
	i := strings.LastIndexByte(p, '/')
	last := p[i+1:]
	n, ok := strings.CutPrefix(last, "v")
	if i < 0 || !ok || n == "" || strings.Trim(n, "0123456789.") != "" {
		return "", true
	}
	if strings.Contains(n, ".") || n[0] == '0' || n == "1" {
		return "", false
	}
	return "/" + last, true
}

// gopkgInMajor returns the suffix of a gopkg.in path. Such a path always ends in ".vN", for every N, optionally
// followed by "-unstable" (https://go.dev/ref/mod#major-version-suffixes and https://gopkg.in).
func gopkgInMajor(p string) (string, bool) {
	base := strings.TrimSuffix(p, "-unstable")
	i := len(base)
	for i > 0 && '0' <= base[i-1] && base[i-1] <= '9' {
		i--
	}
	if i == len(base) || i < 2 || base[i-1] != 'v' || base[i-2] != '.' {
		return "", false
	}
	major := p[i-2:]
	if base[i] == '0' && major != ".v0" {
		return "", false
	}
	return major, true
}

// checkMajor reports whether version v fits the major version suffix of its module path
// (https://go.dev/ref/mod#major-version-suffixes, https://go.dev/ref/mod#incompatible-versions).
func checkMajor(v semver, version, major string) bool {
	if major == "" {
		return v.major == "0" || v.major == "1" || v.incompatible
	}
	if v.incompatible {
		return false // a path with a major version suffix has a go.mod file, so +incompatible never applies
	}
	n := strings.TrimSuffix(major[2:], "-unstable")
	if major[0] == '.' && n == "1" && strings.HasPrefix(version, "v0.0.0-") {
		// The go command accepts a v0.0.0 pseudo-version for gopkg.in/<pkg>.v1, which old pseudo-versions
		// used; refusing it would break builds that the go command allows.
		return true
	}
	return v.major == n
}

// escape returns the case-encoded form of a module path or version: every upper-case letter becomes "!" and the
// lower-case letter (https://go.dev/ref/mod#goproxy-protocol). s is a checked path or version, so it has no "!".
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			b.WriteByte('!')
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// unescape decodes the case encoding. An upper-case letter, a "!" that is not followed by a lower-case letter,
// and any byte outside ASCII make the encoding invalid.
func unescape(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 0x80 || 'A' <= c && c <= 'Z':
			return "", false
		case c == '!':
			if i+1 == len(s) || s[i+1] < 'a' || s[i+1] > 'z' {
				return "", false
			}
			i++
			b.WriteByte(s[i] - ('a' - 'A'))
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}
