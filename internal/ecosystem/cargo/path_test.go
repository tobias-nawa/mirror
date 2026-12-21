// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestParse(t *testing.T) {
	tests := []struct {
		path    string
		kind    ecosystem.Kind
		pkg     string
		version string
		form    string
	}{
		{"config.json", ecosystem.KindMetadata, "", "", MediaJSON},
		{"1/a", ecosystem.KindMetadata, "a", "", MediaIndex},
		{"2/cc", ecosystem.KindMetadata, "cc", "", MediaIndex},
		{"3/s/syn", ecosystem.KindMetadata, "syn", "", MediaIndex},
		{"it/oa/itoa", ecosystem.KindMetadata, "itoa", "", MediaIndex},
		{"se/rd/serde_json", ecosystem.KindMetadata, "serde-json", "", MediaIndex},
		{"my/cr/mycrate", ecosystem.KindMetadata, "mycrate", "", MediaIndex},
		{"crates/itoa/1.0.19/download", ecosystem.KindFile, "itoa", "1.0.19", ""},
		{"crates/MyCrate/0.1.0-rc.1+build.5/download", ecosystem.KindFile, "mycrate", "0.1.0-rc.1+build.5", ""},
		{"crates/serde_json/1.0.0/download", ecosystem.KindFile, "serde-json", "1.0.0", ""},
	}
	a := newAdapter(t)
	for _, tt := range tests {
		for _, method := range []string{"GET", "HEAD"} {
			req, err := a.Parse(method, tt.path, "")
			if err != nil {
				t.Fatalf("Parse(%s %q): %v", method, tt.path, err)
			}
			want := ecosystem.Request{Kind: tt.kind, Package: tt.pkg, Version: tt.version, Path: tt.path, Form: tt.form}
			if req != want {
				t.Errorf("Parse(%q) = %+v, want %+v", tt.path, req, want)
			}
		}
	}
}

func TestParseRefuses(t *testing.T) {
	long := strings.Repeat("a", maxNameLen+1)
	paths := []string{
		"", "/", "config.json/", "CONFIG.JSON", "index/config.json", "api/v1/crates/new", "api/v1/crates?q=x",
		"it/oa/Itoa", "IT/OA/ITOA", "it/oa/itoa/", "/it/oa/itoa", "it/ob/itoa", "1/ab", "2/a", "3/a/syn", "3/syn",
		"sy/n/syn", "it/oa/it.oa", "it/oa/itoa%2f", "1/-", "1/_", "1/1", "2/1a", "-a/bc/-abc", "_a/bc/_abc", "it/oa/it oa",
		"..", "1/..", "it/oa/../../x", lo(long), "it/oa/caf\xc3\xa9",
		"crates/itoa/1.0.19", "crates/itoa/1.0.19/download/", "crates/itoa/1.0.19/download/x",
		"crates/itoa/v1.0.19/download", "crates/itoa/1.0/download", "crates/itoa/01.0.0/download",
		"crates/itoa/1.0.0+/download", "crates/itoa/1.0.0%2b1/download", "crates/itoa//download",
		"crates//1.0.0/download", "crates/it.oa/1.0.0/download", "crates/../1.0.0/download",
		"crates/" + long + "/1.0.0/download", "crates/itoa/1.0.0-" + strings.Repeat("a", maxVersionLen) + "/download",
		"crates/itoa/1.0.0 /download", "crates/1x/1.0.0/download",
		strings.Repeat("a", maxPathLen+1),
	}
	a := newAdapter(t)
	for _, p := range paths {
		_, err := a.Parse("GET", p, "")
		if err == nil {
			t.Errorf("Parse(%q) accepted the path", p)
			continue
		}
		wantCode(t, err, ecosystem.CodeNotFound)
	}
	for _, m := range []string{"PUT", "POST", "DELETE", "PATCH", "get"} {
		if _, err := a.Parse(m, "config.json", ""); err == nil {
			t.Errorf("Parse accepted method %s", m)
		}
	}
}

// lo returns the index path of a name, built the way cargo builds it.
func lo(name string) string { return indexPath(name) }

func TestParseRefusesWhatTheNormalizerRefuses(t *testing.T) {
	a, err := New(Options{Normalize: func(string) (string, error) { return "", errors.New("no") }, VersionKey: testKey})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"it/oa/itoa", "crates/itoa/1.0.0/download"} {
		_, err := a.Parse("GET", p, "")
		wantCode(t, err, ecosystem.CodeNotFound)
	}
	empty, _ := New(Options{Normalize: func(string) (string, error) { return "", nil }, VersionKey: testKey})
	if _, err := empty.Parse("GET", "it/oa/itoa", ""); err == nil {
		t.Error("Parse accepted a name that normalizes to nothing")
	}
}

func TestNewRefusesMissingRules(t *testing.T) {
	for _, o := range []Options{{}, {Normalize: testNormalize}, {VersionKey: testKey}} {
		if _, err := New(o); err == nil {
			t.Errorf("New(%+v) accepted the options", o)
		}
	}
	a := newAdapter(t)
	if a.Type() != "cargo" || !a.Rewrites() {
		t.Errorf("Type() = %q, Rewrites() = %v", a.Type(), a.Rewrites())
	}
}

func TestIndexPath(t *testing.T) {
	tests := map[string]string{
		"a": "1/a", "AB": "2/ab", "Syn": "3/s/syn", "cargo": "ca/rg/cargo", "MyCrate": "my/cr/mycrate",
		"serde_json": "se/rd/serde_json",
	}
	for name, want := range tests {
		if got := indexPath(name); got != want {
			t.Errorf("indexPath(%q) = %q, want %q", name, got, want)
		}
	}
	// {prefix} keeps the case (https://doc.rust-lang.org/cargo/reference/registry-index.html, "Index files").
	if got := prefix("MyCrate"); got != "My/Cr" {
		t.Errorf("prefix(MyCrate) = %q", got)
	}
}

func TestReparse(t *testing.T) {
	a := newAdapter(t)
	bad := []ecosystem.Request{
		{Kind: ecosystem.KindMetadata, Package: "other", Path: "it/oa/itoa"},
		{Kind: ecosystem.KindFile, Package: "itoa", Version: "1.0.0", Path: "crates/itoa/1.0.19/download"},
		{Kind: ecosystem.KindMetadata, Package: "itoa", Path: "x/itoa"},
	}
	for _, req := range bad {
		if _, err := a.reparse(req); err == nil {
			t.Errorf("reparse(%+v) accepted the request", req)
		}
	}
}
