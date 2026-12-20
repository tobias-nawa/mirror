// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestParseAccepts(t *testing.T) {
	tests := []struct {
		name, path      string
		kind            ecosystem.Kind
		module, version string
	}{
		{"list", "golang.org/x/text/@v/list", ecosystem.KindMetadata, "golang.org/x/text", ""},
		{"latest", "golang.org/x/text/@latest", ecosystem.KindMetadata, "golang.org/x/text", ""},
		{"info", "golang.org/x/text/@v/v0.14.0.info", ecosystem.KindMetadata, "golang.org/x/text", "v0.14.0"},
		{"mod", "golang.org/x/text/@v/v0.14.0.mod", ecosystem.KindFile, "golang.org/x/text", "v0.14.0"},
		{"zip", "golang.org/x/text/@v/v0.14.0.zip", ecosystem.KindFile, "golang.org/x/text", "v0.14.0"},
		{"case encoded", "github.com/!burnt!sushi/toml/@v/v1.3.2.zip", ecosystem.KindFile,
			"github.com/BurntSushi/toml", "v1.3.2"},
		{"case encoded version", "example.com/m/@v/v1.0.0-!r!c1.info", ecosystem.KindMetadata,
			"example.com/m", "v1.0.0-RC1"},
		{"incompatible", "github.com/docker/docker/@v/v20.10.24+incompatible.mod", ecosystem.KindFile,
			"github.com/docker/docker", "v20.10.24+incompatible"},
		{"pseudo-version", "example.com/m/@v/v0.0.0-20191109021931-daa7c04131f5.zip", ecosystem.KindFile,
			"example.com/m", "v0.0.0-20191109021931-daa7c04131f5"},
		{"pseudo-version after release", "example.com/m/@v/v1.2.4-0.20191109021931-daa7c04131f5.info",
			ecosystem.KindMetadata, "example.com/m", "v1.2.4-0.20191109021931-daa7c04131f5"},
		{"incompatible pseudo-version", "example.com/m/@v/v2.0.1-20200722182040-012345abcdef+incompatible.info",
			ecosystem.KindMetadata, "example.com/m", "v2.0.1-20200722182040-012345abcdef+incompatible"},
		{"major suffix", "example.com/m/v2/@v/v2.1.0.info", ecosystem.KindMetadata, "example.com/m/v2", "v2.1.0"},
		{"gopkg.in", "gopkg.in/yaml.v3/@v/v3.0.1.mod", ecosystem.KindFile, "gopkg.in/yaml.v3", "v3.0.1"},
		{"gopkg.in v0", "gopkg.in/check.v0/@v/v0.1.0.mod", ecosystem.KindFile, "gopkg.in/check.v0", "v0.1.0"},
		{"gopkg.in v1 old pseudo", "gopkg.in/check.v1/@v/v0.0.0-20161208181325-20d25e280405.mod",
			ecosystem.KindFile, "gopkg.in/check.v1", "v0.0.0-20161208181325-20d25e280405"},
		{"gopkg.in unstable", "gopkg.in/foo.v2-unstable/@v/v2.0.0.info", ecosystem.KindMetadata,
			"gopkg.in/foo.v2-unstable", "v2.0.0"},
		{"one element", "example.com/@v/list", ecosystem.KindMetadata, "example.com", ""},
		{"v without number", "example.com/v/@v/v1.0.0.info", ecosystem.KindMetadata, "example.com/v", "v1.0.0"},
		{"tilde not before digits", "example.com/a~b/@v/list", ecosystem.KindMetadata, "example.com/a~b", ""},
		{"two dots inside an element", "0..0/@latest", ecosystem.KindMetadata, "0..0", ""},
		{"reserved name after dot", "example.com/x.con/@v/list", ecosystem.KindMetadata, "example.com/x.con", ""},
	}
	a := New(Options{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, method := range []string{"GET", "HEAD"} {
				req, err := a.Parse(method, tt.path, "")
				if err != nil {
					t.Fatalf("Parse(%q): %v", tt.path, err)
				}
				want := ecosystem.Request{Kind: tt.kind, Package: tt.module, Version: tt.version, Path: tt.path}
				switch {
				case strings.HasSuffix(tt.path, "/@v/list"):
					want.Form = MediaList
				case tt.kind == ecosystem.KindMetadata:
					want.Form = MediaInfo
				}
				if req != want {
					t.Fatalf("Parse(%q) = %+v, want %+v", tt.path, req, want)
				}
			}
		})
	}
}

func TestParseRefuses(t *testing.T) {
	long := "example.com/" + strings.Repeat("a", maxPathLen) + "/@v/list"
	tests := []struct{ name, method, path string }{
		{"post", "POST", "golang.org/x/text/@v/list"},
		{"empty", "GET", ""},
		{"no endpoint", "GET", "golang.org/x/text"},
		{"sumdb supported", "GET", "sumdb/sum.golang.org/supported"},
		{"sumdb lookup", "GET", "sumdb/sum.golang.org/lookup/golang.org/x/text@v0.14.0"},
		{"unknown endpoint", "GET", "golang.org/x/text/@v/other"},
		{"unknown extension", "GET", "golang.org/x/text/@v/v0.14.0.tar"},
		{"no extension", "GET", "golang.org/x/text/@v/v0"},
		{"at other", "GET", "golang.org/x/text/@x/list"},
		{"latest suffix", "GET", "golang.org/x/text/@latest/x"},
		{"list suffix", "GET", "golang.org/x/text/@v/list/x"},
		{"dot dot element", "GET", "golang.org/../x/@v/list"},
		{"dot dot module", "GET", "../@v/list"},
		{"dot dot version", "GET", "golang.org/x/text/@v/../../x.info"},
		{"slash in version", "GET", "golang.org/x/text/@v/v1.0.0/x.info"},
		{"leading slash", "GET", "/golang.org/x/text/@v/list"},
		{"double slash", "GET", "golang.org//text/@v/list"},
		{"leading dot", "GET", "golang.org/.x/@v/list"},
		{"trailing dot", "GET", "golang.org/x./@v/list"},
		{"upper case without bang", "GET", "github.com/BurntSushi/toml/@v/list"},
		{"upper case domain", "GET", "!git!hub.com/x/@v/list"},
		{"bang at end", "GET", "github.com/x!/@v/list"},
		{"bang before digit", "GET", "github.com/!1/@v/list"},
		{"bang in version", "GET", "example.com/m/@v/v1.0.0-!.info"},
		{"upper case version", "GET", "example.com/m/@v/v1.0.0-RC1.info"},
		{"nul", "GET", "example.com/m\x00/@v/list"},
		{"nul in version", "GET", "example.com/m/@v/v1.0.0\x00.info"},
		{"non-ASCII", "GET", "example.com/m\xc3\xa9/@v/list"},
		{"space", "GET", "example.com/a b/@v/list"},
		{"backslash", "GET", "example.com/a\\b/@v/list"},
		{"percent", "GET", "example.com/a%2e/@v/list"},
		{"plus in path", "GET", "example.com/a+b/@v/list"},
		{"too long", "GET", long},
		{"domain without dot", "GET", "localhost/m/@v/list"},
		{"domain leading dash", "GET", "-example.com/m/@v/list"},
		{"domain underscore", "GET", "ex_ample.com/m/@v/list"},
		{"windows name", "GET", "example.com/con/@v/list"},
		{"windows name before dot", "GET", "example.com/Lpt1.txt/@v/list"},
		{"windows short name", "GET", "example.com/exampl~1/@v/list"},
		{"suffix v1", "GET", "example.com/m/v1/@v/list"},
		{"suffix v0", "GET", "example.com/m/v0/@v/list"},
		{"suffix leading zero", "GET", "example.com/m/v02/@v/list"},
		{"suffix with dot", "GET", "example.com/m/v2.1/@v/list"},
		{"gopkg.in without suffix", "GET", "gopkg.in/yaml/@v/list"},
		{"gopkg.in leading zero", "GET", "gopkg.in/yaml.v02/@v/list"},
		{"gopkg.in v0 unstable", "GET", "gopkg.in/yaml.v0-unstable/@v/list"},
		{"branch name", "GET", "golang.org/x/text/@v/master.info"},
		{"commit hash", "GET", "golang.org/x/text/@v/6c97a165dd66.info"},
		{"short version", "GET", "golang.org/x/text/@v/v1.2.info"},
		{"no v", "GET", "golang.org/x/text/@v/1.2.3.info"},
		{"leading zero", "GET", "golang.org/x/text/@v/v1.02.3.info"},
		{"build metadata", "GET", "golang.org/x/text/@v/v1.2.3+meta.info"},
		{"empty pre-release", "GET", "golang.org/x/text/@v/v1.2.3-.info"},
		{"pre-release leading zero", "GET", "golang.org/x/text/@v/v1.2.3-01.info"},
		{"long version", "GET", "golang.org/x/text/@v/v1.2.3-" + strings.Repeat("a", maxVersionLen) + ".info"},
		{"major mismatch", "GET", "golang.org/x/text/@v/v2.0.0.info"},
		{"suffix mismatch", "GET", "example.com/m/v2/@v/v3.0.0.info"},
		{"incompatible v1", "GET", "example.com/m/@v/v1.0.0+incompatible.info"},
		{"incompatible with suffix", "GET", "example.com/m/v2/@v/v2.0.0+incompatible.info"},
		{"gopkg.in mismatch", "GET", "gopkg.in/yaml.v3/@v/v2.0.0.info"},
		{"gopkg.in v2 old pseudo", "GET", "gopkg.in/yaml.v2/@v/v0.0.0-20161208181325-20d25e280405.mod"},
	}
	a := New(Options{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := a.Parse(tt.method, tt.path, "")
			var ee *ecosystem.Error
			if !errors.As(err, &ee) || ee.Code != ecosystem.CodeNotFound {
				t.Fatalf("Parse(%q) error = %v, want code %s", tt.path, err, ecosystem.CodeNotFound)
			}
			if strings.ContainsRune(ee.Msg, 0) {
				t.Fatalf("message carries a NUL from the input: %q", ee.Msg)
			}
		})
	}
}

func TestEscapeRoundTrip(t *testing.T) {
	for _, s := range []string{"github.com/BurntSushi/toml", "example.com/m", "v1.0.0-RC1", "A"} {
		got, ok := unescape(escape(s))
		if !ok || got != s {
			t.Errorf("unescape(escape(%q)) = %q, %v", s, got, ok)
		}
	}
	if got := escape("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Errorf("escape = %q", got)
	}
}

func TestReparseRejectsForgedRequest(t *testing.T) {
	a := New(Options{})
	req, err := a.Parse("GET", "golang.org/x/text/@v/v0.14.0.info", "")
	if err != nil {
		t.Fatal(err)
	}
	req.Package = "golang.org/x/net"
	if _, err := a.Metadata(t.Context(), newFakeFetcher(), req); err == nil {
		t.Fatal("Metadata accepted a request whose package does not match its path")
	}
	if err := a.Render(new(strings.Builder), req, ecosystem.Metadata{}, nil, ""); err == nil {
		t.Fatal("Render accepted a request whose package does not match its path")
	}
	req.Path = "x"
	if _, err := a.Metadata(t.Context(), newFakeFetcher(), req); err == nil {
		t.Fatal("Metadata accepted a request with an invalid path")
	}
}

func TestTypeAndRewrites(t *testing.T) {
	a := New(Options{})
	if a.Type() != "go" || !a.Rewrites() {
		t.Fatalf("Type() = %q, Rewrites() = %v", a.Type(), a.Rewrites())
	}
}
