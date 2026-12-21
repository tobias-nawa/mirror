// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"errors"
	"net/url"
	"strings"
)

// Limits on a request path. The path names a file below the upstream URL, so it is bounded before any part of it
// reaches a request or a log. Starting values: the longest path of a package file of Fedora 44 updates has about
// 130 bytes and 6 segments (read on 2026-12-21).
const (
	MaxPathLen      = 1024
	MaxPathSegments = 32
)

var errPath = errors.New("the path is not a relative path of printable ASCII without empty, \".\", or \"..\" " +
	"segments, within the length limits")

// CheckPath refuses a path that is not a clean relative path: empty, longer than MaxPathLen, with more than
// MaxPathSegments segments, with an empty, "." or ".." segment, or with a byte that is not printable ASCII, a space,
// a backslash, or one of ? and #, which would end the path of a URL.
func CheckPath(p string) error {
	if p == "" || len(p) > MaxPathLen || strings.Count(p, "/") >= MaxPathSegments {
		return errPath
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c <= ' ' || c > '~' || c == '\\' || c == '?' || c == '#' {
			return errPath
		}
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errPath
		}
	}
	return nil
}

// Source returns the source of a checked path for the Fetcher: the path, percent-encoded where a URL needs it, so
// that a "%" or a ":" in a file name stays part of the name.
func Source(p string) string {
	return "./" + (&url.URL{Path: p}).EscapedPath()
}

// Dirs returns the folders that hold the file at the checked path p, nearest first, each with a trailing "/", and
// "" for the top folder, at most max of them.
func Dirs(p string, max int) []string {
	var out []string
	for len(out) < max {
		i := strings.LastIndexByte(p, '/')
		if i < 0 {
			return append(out, "")
		}
		p = p[:i]
		out = append(out, p+"/")
	}
	return out
}
