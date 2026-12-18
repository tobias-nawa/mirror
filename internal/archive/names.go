// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// checkName returns the rule that name breaks, or an empty string. The rules reject every form that leaves a folder
// or names a different file on Linux, macOS, or Windows, whatever the system mirror runs on: the check uses no
// function of path/filepath, whose answer depends on the system. A directory name may end in one slash.
func checkName(name string, dir bool) string {
	switch {
	case name == "":
		return RuleNameEmpty
	case !utf8.ValidString(name):
		return RuleNameEncoding
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		// NUL ends a name in C, and a newline splits the lines of a Go module hash (dirhash.Hash1).
		return RuleNameControl
	case strings.Contains(name, `\`):
		// Windows reads a backslash as a separator, so "a\..\..\b" leaves the folder there.
		return RuleNameBackslash
	case name[0] == '/':
		return RuleNameAbsolute
	}
	if dir {
		name = strings.TrimSuffix(name, "/")
	}
	if len(name) >= 2 && name[1] == ':' && isASCIILetter(name[0]) {
		// "C:" and "C:x" name a drive or the current folder of a drive on Windows.
		return RuleNameDrive
	}
	return checkElements(name)
}

// checkElements rejects ".." anywhere, then "." and empty elements. An unclean name such as "a//b" or "./a" names
// the same file as a clean one, which would hide a duplicate from the duplicate check.
func checkElements(name string) string {
	unclean := false
	for elem := range strings.SplitSeq(name, "/") {
		switch elem {
		case "..":
			return RuleNameDotDot
		case "", ".":
			unclean = true
		}
	}
	if unclean {
		return RuleNameNotClean
	}
	return ""
}

func isASCIILetter(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// nameSet finds names that are equal under Unicode case folding, as strings.EqualFold compares them. A Go module zip
// must not have two such names (https://go.dev/ref/mod#zip-files), and they collide on the case-insensitive file
// systems of Windows and macOS.
type nameSet map[string]struct{}

// add records name and reports false when an equal name was there before. A directory "a/" and a file "a" are equal.
func (s nameSet) add(name string, dir bool) bool {
	if dir {
		name = strings.TrimSuffix(name, "/")
	}
	key := foldName(name)
	if _, ok := s[key]; ok {
		return false
	}
	s[key] = struct{}{}
	return true
}

// foldName maps every rune to the smallest rune of its case folding orbit, so two names have the same key exactly
// when strings.EqualFold reports them equal. This is the method of ToFold in cmd/go/internal/str.
func foldName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				r = next
				break
			}
			r = next
		}
		b.WriteRune(r)
	}
	return b.String()
}
