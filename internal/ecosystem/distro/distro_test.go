// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEncodingOf(t *testing.T) {
	tests := map[string]struct {
		enc   string
		known bool
	}{
		"primary.xml.gz": {Gzip, true}, "primary.xml.zst": {Zstd, true}, "primary.xml.xz": {XZ, true},
		"primary.xml.bz2": {Bzip2, true}, "primary.xml": {Plain, true}, "primary": {Plain, true},
		"primary.xml.zck": {"", false}, "primary.xml.lz4": {"", false}, "a.lzma": {"", false}, "a.Z": {"", false},
	}
	for name, want := range tests {
		if enc, known := EncodingOf(name); enc != want.enc || known != want.known {
			t.Errorf("EncodingOf(%q) = %q, %v, want %q, %v", name, enc, known, want.enc, want.known)
		}
	}
}

func TestCheckPath(t *testing.T) {
	good := []string{"a", "repodata/repomd.xml", "fedora/44/Packages/d/demo-1.0-1.fc44.noarch.rpm",
		"libstdc++-1:2.rpm", "a%20b", strings.Repeat("a/", MaxPathSegments-1) + "a", strings.Repeat("a", MaxPathLen)}
	for _, p := range good {
		if err := CheckPath(p); err != nil {
			t.Errorf("CheckPath(%q) = %v", p, err)
		}
	}
	bad := []string{"", "/a", "a/", "a//b", "./a", "a/./b", "a/../b", "..", "a b", "a\\b", "a?b", "a#b", "a\tb",
		"caf\u00e9", "a\x7f", strings.Repeat("a/", MaxPathSegments) + "a", strings.Repeat("a", MaxPathLen+1)}
	for _, p := range bad {
		if err := CheckPath(p); err == nil {
			t.Errorf("CheckPath(%q) passed", p)
		}
	}
}

func TestSource(t *testing.T) {
	tests := map[string]string{
		"repodata/repomd.xml":    "./repodata/repomd.xml",
		"a:b/c%d.rpm":            "./a:b/c%25d.rpm",
		"Packages/libstdc++.rpm": "./Packages/libstdc++.rpm",
	}
	for in, want := range tests {
		if got := Source(in); got != want {
			t.Errorf("Source(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDirs(t *testing.T) {
	tests := []struct {
		path string
		max  int
		want []string
	}{
		{"a/b/c/f.rpm", 10, []string{"a/b/c/", "a/b/", "a/", ""}},
		{"a/b/c/f.rpm", 2, []string{"a/b/c/", "a/b/"}},
		{"f.rpm", 3, []string{""}},
		{"a/f.rpm", 0, nil},
	}
	for _, tt := range tests {
		if got := Dirs(tt.path, tt.max); !slices.Equal(got, tt.want) {
			t.Errorf("Dirs(%q, %d) = %q, want %q", tt.path, tt.max, got, tt.want)
		}
	}
}

func TestAbsent(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	a := NewAbsent(time.Minute, 2)
	a.Miss("x/", now)
	if a.Has("x/", now) {
		t.Error("one miss counts as absent")
	}
	a.Miss("x/", now.Add(time.Second))
	if !a.Has("x/", now.Add(59*time.Second)) || a.Has("y/", now) {
		t.Error("Has does not see two misses, or sees a key never missed")
	}
	if a.Has("x/", now.Add(time.Minute+time.Second)) {
		t.Error("an expired key is still there")
	}
	// A miss after the lifetime starts over.
	a.Miss("x/", now)
	a.Miss("x/", now.Add(2*time.Minute))
	if a.Has("x/", now.Add(2*time.Minute)) {
		t.Error("two misses further apart than the lifetime count as absent")
	}
	// A key that was present never counts as absent.
	a.Present("r/")
	a.Miss("r/", now)
	a.Miss("r/", now)
	if a.Has("r/", now) {
		t.Error("a present key counts as absent")
	}
	// Full maps are cleared before a new key.
	a.Miss("a/", now)
	a.Miss("b/", now)
	if _, ok := a.misses["x/"]; ok || len(a.misses) != 1 {
		t.Errorf("a full map is not cleared before a new key: %v", a.misses)
	}
	a.Present("s/")
	a.Present("t/")
	if len(a.present) != 1 {
		t.Errorf("present holds %d keys after a new key in a full map", len(a.present))
	}
}
