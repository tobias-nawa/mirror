// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"strings"
	"testing"
)

func TestSplitPath(t *testing.T) {
	cases := []struct {
		in                string
		typ, mirror, rest string
		ok                bool
	}{
		{"/go/main/a/b", "go", "main", "a/b", true},
		{"/go/main/", "go", "main", "", true},
		{"/go//x", "go", "", "x", true},
		{"//main/x", "", "main", "x", true},
		{"/go/main", "", "", "", false},
		{"/go/", "", "", "", false},
		{"/go", "", "", "", false},
		{"/", "", "", "", false},
		{"", "", "", "", false},
		{"go/main/x", "", "", "", false},
		{"*", "", "", "", false},
	}
	for _, tc := range cases {
		typ, mirror, rest, ok := splitPath(tc.in)
		if typ != tc.typ || mirror != tc.mirror || rest != tc.rest || ok != tc.ok {
			t.Errorf("splitPath(%q) = %q %q %q %v", tc.in, typ, mirror, rest, ok)
		}
	}
}

func TestValidMirrorName(t *testing.T) {
	cases := []struct {
		in string
		ok bool
	}{
		{"npmjs", true},
		{"go-proxy", true},
		{"a", true},
		{"0", true},
		{"a-1-b", true},
		{strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false},
		{"", false},
		{"-a", false},
		{"a-", false},
		{"-", false},
		{"A", false},
		{"a_b", false},
		{"a.b", false},
		{"..", false},
		{"a b", false},
		{"a\x00", false},
		{"\xc3\xa4", false},
	}
	for _, tc := range cases {
		if got := validMirrorName(tc.in); got != tc.ok {
			t.Errorf("validMirrorName(%q) = %v", tc.in, got)
		}
	}
}

func TestValidType(t *testing.T) {
	cases := []struct {
		in string
		ok bool
	}{
		{"go", true},
		{"pacman", true},
		{"a1", true},
		{"", false},
		{"Go", false},
		{"a-b", false},
		{"a/b", false},
		{"a.b", false},
	}
	for _, tc := range cases {
		if got := validType(tc.in); got != tc.ok {
			t.Errorf("validType(%q) = %v", tc.in, got)
		}
	}
}
