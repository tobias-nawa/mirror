// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestNew(t *testing.T) {
	for _, opts := range []Options{{}, {Normalize: testNormalize}, {VersionKey: testKey}} {
		if _, err := New(opts); err == nil {
			t.Errorf("New(%+v) accepted options without both rules", opts)
		}
	}
	a := newAdapter(t)
	if a.Type() != "nuget" || !a.Rewrites() {
		t.Errorf("Type() = %q, Rewrites() = %v", a.Type(), a.Rewrites())
	}
}

func TestParse(t *testing.T) {
	a := newAdapter(t)
	tests := []struct {
		path    string
		kind    ecosystem.Kind
		pkg     string
		version string
	}{
		{"index.json", ecosystem.KindMetadata, "", ""},
		{"flat/newtonsoft.json/index.json", ecosystem.KindMetadata, "newtonsoft.json", ""},
		{"registration/newtonsoft.json/index.json", ecosystem.KindMetadata, "newtonsoft.json", ""},
		{"flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg", ecosystem.KindFile, "newtonsoft.json", "13.0.3"},
		{"flat/newtonsoft.json/14.0.1-beta2/newtonsoft.json.14.0.1-beta2.nupkg", ecosystem.KindFile,
			"newtonsoft.json", "14.0.1-beta2"},
		{"flat/a/1.0.0.1/a.1.0.0.1.nupkg", ecosystem.KindFile, "a", "1.0.0.1"},
		{"flat/index.json/index.json", ecosystem.KindMetadata, "index.json", ""},
		{"flat/_x-y/index.json", ecosystem.KindMetadata, "_x-y", ""},
	}
	for _, tt := range tests {
		for _, method := range []string{"GET", "HEAD"} {
			req, err := a.Parse(method, tt.path, "application/json")
			if err != nil {
				t.Fatalf("Parse(%s %q): %v", method, tt.path, err)
			}
			want := ecosystem.Request{Kind: tt.kind, Package: tt.pkg, Version: tt.version, Path: tt.path}
			if tt.kind == ecosystem.KindMetadata {
				want.Form = MediaJSON
			}
			if req != want {
				t.Errorf("Parse(%q) = %+v, want %+v", tt.path, req, want)
			}
		}
	}
}

func TestParseRefuses(t *testing.T) {
	a := newAdapter(t)
	tests := []struct{ path, msg string }{
		{"", "not a request"},
		{"index.json/", "not a request"},
		{"v3/index.json", "not a request"},
		{"query?q=json", "not a request"},
		{"flat/Newtonsoft.Json/index.json", "in lower case"},
		{"flat/newtonsoft..json/index.json", "no valid NuGet package ID"},
		{"flat/../index.json", "no valid NuGet package ID"},
		{"flat/.a/index.json", "no valid NuGet package ID"},
		{"flat/a b/index.json", "no valid NuGet package ID"},
		{"flat/" + strings.Repeat("a", maxIDLen+1) + "/index.json", "no valid NuGet package ID"},
		{"flat//index.json", "no valid NuGet package ID"},
		{"flat/newtonsoft.json", "a path in flat/"},
		{"flat/newtonsoft.json/index.json/x", "of the folder"},
		{"flat/a/b/c/d", "a path in flat/"},
		{"flat/newtonsoft.json/13.0.3/newtonsoft.json.nuspec", "inside the .nupkg"},
		{"flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.2.nupkg", "of the folder"},
		{"flat/newtonsoft.json/13.0.3/other.13.0.3.nupkg", "of the folder"},
		{"flat/newtonsoft.json/13.0.3.0/newtonsoft.json.13.0.3.0.nupkg", "normalized"},
		{"flat/newtonsoft.json/14.0.1-Beta2/newtonsoft.json.14.0.1-Beta2.nupkg", "normalized"},
		{"flat/newtonsoft.json/13.0.3+b/newtonsoft.json.13.0.3+b.nupkg", "normalized"},
		{"flat/newtonsoft.json/latest/newtonsoft.json.latest.nupkg", "normalized"},
		{"flat/newtonsoft.json/" + strings.Repeat("1", maxVersionLen+1) + "/x.nupkg", "of the folder"},
		{"registration/newtonsoft.json/index.json/x", "registration/<id>/index.json"},
		{"registration/newtonsoft.json/13.0.3.json", "registration/<id>/index.json"},
		{"registration/a/b/index.json", "registration/<id>/index.json"},
		{"flat/" + strings.Repeat("a/", maxPathLen), "longer than"},
	}
	for _, tt := range tests {
		_, err := a.Parse("GET", tt.path, "")
		wantCode(t, err, ecosystem.CodeNotFound)
		if !strings.Contains(err.Error(), tt.msg) {
			t.Errorf("Parse(%q) = %v, want a message with %q", tt.path, err, tt.msg)
		}
	}
	for _, method := range []string{"PUT", "POST", "DELETE", "get"} {
		_, err := a.Parse(method, "index.json", "")
		wantCode(t, err, ecosystem.CodeNotFound)
	}
}

// A key that the version rule returns but that is no key is refused, so it never reaches a URL.
func TestParseRefusesABadKey(t *testing.T) {
	a, err := New(Options{Normalize: testNormalize, VersionKey: func(v string) (string, error) { return v, nil }})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"1.0", "1.0.0.0.0", "1.0.0-A", "01.0.0", "1.0.0-", "1.0.0-a..b", "1.0.0-a_b"} {
		path := "flat/a/" + v + "/a." + v + ".nupkg"
		if _, err := a.Parse("GET", path, ""); err == nil {
			t.Errorf("Parse(%q) accepted the version", path)
		}
	}
	// An ID that a lax normalizer accepts is still checked.
	lax, err := New(Options{Normalize: func(s string) (string, error) { return s, nil }, VersionKey: testKey})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "a..b", "a.", "A", strings.Repeat("a", maxIDLen+1)} {
		for _, path := range []string{"flat/" + id + "/index.json", "flat/" + id + "/1.0.0/" + id + ".1.0.0.nupkg"} {
			if _, err := lax.Parse("GET", path, ""); err == nil {
				t.Errorf("Parse(%q) accepted the ID", path)
			}
		}
	}
}

func TestReparse(t *testing.T) {
	a := newAdapter(t)
	req := parse(t, a, "flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg")
	req.Version = "12.0.1"
	if _, err := a.reparse(req); err == nil {
		t.Error("reparse accepted a request whose version differs from its path")
	}
	req = parse(t, a, "flat/newtonsoft.json/index.json")
	req.Path = "flat/Newtonsoft.Json/index.json"
	if _, err := a.reparse(req); err == nil {
		t.Error("reparse accepted a request with a path Parse refuses")
	}
}
