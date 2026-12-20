// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

const corgi = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"

func TestParse(t *testing.T) {
	tests := []struct {
		name, method, path, accept string
		want                       ecosystem.Request
	}{
		{"document", "GET", "left-pad", "application/json",
			ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "left-pad", Path: "left-pad", Form: FormFull}},
		{"abbreviated", "GET", "left-pad", corgi, ecosystem.Request{Kind: ecosystem.KindMetadata,
			Package: "left-pad", Path: "left-pad", Form: FormAbbreviated}},
		{"head", "HEAD", "left-pad", "", ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "left-pad",
			Path: "left-pad", Form: FormFull}},
		{"scoped", "GET", "@types/node", "", ecosystem.Request{Kind: ecosystem.KindMetadata,
			Package: "@types/node", Path: "@types/node", Form: FormFull}},
		{"legacy capitals", "GET", "JSONStream", "", ecosystem.Request{Kind: ecosystem.KindMetadata,
			Package: "JSONStream", Path: "JSONStream", Form: FormFull}},
		{"tarball", "GET", "left-pad/-/left-pad-1.3.0.tgz", corgi, ecosystem.Request{Kind: ecosystem.KindFile,
			Package: "left-pad", Version: "1.3.0", Path: "left-pad/-/left-pad-1.3.0.tgz"}},
		{"scoped tarball", "GET", "@types/node/-/node-22.0.0-rc.1.tgz", "", ecosystem.Request{
			Kind: ecosystem.KindFile, Package: "@types/node", Version: "22.0.0-rc.1",
			Path: "@types/node/-/node-22.0.0-rc.1.tgz"}},
		{"dashes in name", "GET", "a-b-c/-/a-b-c-1.0.0-x-y.tgz", "", ecosystem.Request{Kind: ecosystem.KindFile,
			Package: "a-b-c", Version: "1.0.0-x-y", Path: "a-b-c/-/a-b-c-1.0.0-x-y.tgz"}},
	}
	a := New()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := a.Parse(tt.method, tt.path, tt.accept)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("Parse = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseRefused(t *testing.T) {
	tests := []struct{ name, method, path string }{
		{"put", "PUT", "left-pad"},
		{"delete", "DELETE", "left-pad/-/left-pad-1.3.0.tgz"},
		{"empty", "GET", ""},
		{"search", "GET", "-/v1/search"},
		{"audit", "GET", "-/npm/v1/security/advisories/bulk"},
		{"version document", "GET", "left-pad/1.3.0"},
		{"scope only", "GET", "@types"},
		{"empty scope", "GET", "@/node"},
		{"empty scoped name", "GET", "@types/"},
		{"scoped name with dot", "GET", "@types/.node"},
		{"scope dot dot", "GET", "@../x"},
		{"scope dot", "GET", "@./x"},
		{"scope dot dot tarball", "GET", "@../x/-/x-1.0.0.tgz"},
		{"leading dot", "GET", ".bin"},
		{"leading dash", "GET", "-x"},
		{"leading underscore", "GET", "_x"},
		{"dot dot", "GET", ".."},
		{"node_modules", "GET", "Node_Modules"},
		{"favicon", "GET", "favicon.ico"},
		{"space", "GET", "left pad"},
		{"percent", "GET", "left%2fpad"},
		{"backslash", "GET", "a\\b"},
		{"non-ASCII", "GET", "caf\xc3\xa9"},
		{"too long", "GET", strings.Repeat("a", maxNameLen+1)},
		{"path too long", "GET", strings.Repeat("a", maxPathLen+1)},
		{"tarball of another name", "GET", "left-pad/-/right-pad-1.3.0.tgz"},
		{"tarball with scope in file", "GET", "@types/node/-/@types/node-1.0.0.tgz"},
		{"tarball not tgz", "GET", "left-pad/-/left-pad-1.3.0.tar.gz"},
		{"tarball bad version", "GET", "left-pad/-/left-pad-01.3.0.tgz"},
		{"tarball v prefix", "GET", "left-pad/-/left-pad-v1.3.0.tgz"},
		{"tarball build metadata", "GET", "left-pad/-/left-pad-1.3.0+b.tgz"},
		{"tarball extra segment", "GET", "left-pad/-/x/left-pad-1.3.0.tgz"},
		{"no dash segment", "GET", "left-pad/x/left-pad-1.3.0.tgz"},
	}
	a := New()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := a.Parse(tt.method, tt.path, "")
			wantCode(t, err, ecosystem.CodeNotFound)
		})
	}
}

func TestFormOf(t *testing.T) {
	tests := []struct{ accept, want string }{
		{"", FormFull},
		{"application/json", FormFull},
		{corgi, FormAbbreviated},
		{"application/vnd.npm.install-v1+json", FormAbbreviated},
		{"Application/Vnd.Npm.Install-V1+Json", FormAbbreviated},
		{"application/vnd.npm.install-v1+json;q=0.5, application/json", FormFull},
		{"application/vnd.npm.install-v1+json;q=0, */*", FormFull},
		{"application/vnd.npm.install-v1+json;q=0.5, */*;q=0.4", FormAbbreviated},
		{"application/vnd.npm.install-v1+json;q=0.5, application/*", FormFull},
		{"application/vnd.npm.install-v1+json;q=NaN, application/json;q=0.9", FormAbbreviated},
		{"application/vnd.npm.install-v1+json;q=2, application/json;q=0.9", FormAbbreviated},
		{"application/vnd.npm.install-v1+json; charset=utf-8; q=0.8, application/json; q=0.9", FormFull},
		{"text/html", FormFull},
	}
	for _, tt := range tests {
		if got := formOf(tt.accept); got != tt.want {
			t.Errorf("formOf(%q) = %q, want %q", tt.accept, got, tt.want)
		}
	}
}

func TestSourceAndTarballPath(t *testing.T) {
	if got := source("@types/node"); got != "@types%2fnode" {
		t.Errorf("source = %q", got)
	}
	if got := source("left-pad"); got != "left-pad" {
		t.Errorf("source = %q", got)
	}
	if got := tarballPath("@types/node", "1.0.0"); got != "@types/node/-/node-1.0.0.tgz" {
		t.Errorf("tarballPath = %q", got)
	}
}

func TestReparse(t *testing.T) {
	a := New()
	req, err := a.Parse("GET", "left-pad/-/left-pad-1.3.0.tgz", "")
	if err != nil {
		t.Fatal(err)
	}
	req.Version = "1.3.1"
	if _, err := reparse(req); err == nil {
		t.Fatal("reparse accepted a request whose version differs from its path")
	}
	req.Path = "/x"
	if _, err := reparse(req); err == nil {
		t.Fatal("reparse accepted an invalid path")
	}
}
