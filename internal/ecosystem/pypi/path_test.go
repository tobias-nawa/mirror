// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

const pipAccept = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"

func TestNew(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("New without a normalizer did not fail")
	}
	a := newAdapter(t)
	if a.Type() != "pypi" || !a.Rewrites() {
		t.Fatalf("Type() = %q, Rewrites() = %v", a.Type(), a.Rewrites())
	}
}

func TestParse(t *testing.T) {
	tests := []struct {
		path, accept string
		want         ecosystem.Request
	}{
		{"simple/", "", ecosystem.Request{Kind: ecosystem.KindMetadata, Path: "simple/", Form: MediaText}},
		{"simple/requests/", pipAccept, ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "requests",
			Path: "simple/requests/", Form: MediaJSON}},
		{"simple/zope-interface/", "text/html", ecosystem.Request{Kind: ecosystem.KindMetadata,
			Package: "zope-interface", Path: "simple/zope-interface/", Form: MediaText}},
		{"files/requests/requests-2.34.2-py3-none-any.whl", pipAccept, ecosystem.Request{Kind: ecosystem.KindFile,
			Package: "requests", Version: "2.34.2", Path: "files/requests/requests-2.34.2-py3-none-any.whl"}},
		{"files/requests/requests-2.34.2-py3-none-any.whl.metadata", "", ecosystem.Request{
			Kind: ecosystem.KindFile, Package: "requests", Version: "2.34.2",
			Path: "files/requests/requests-2.34.2-py3-none-any.whl.metadata"}},
		{"files/python-dateutil/python-dateutil-2.8.2.tar.gz", "", ecosystem.Request{Kind: ecosystem.KindFile,
			Package: "python-dateutil", Version: "2.8.2", Path: "files/python-dateutil/python-dateutil-2.8.2.tar.gz"}},
		{"files/django/Django-1.0.ZIP", "", ecosystem.Request{Kind: ecosystem.KindFile, Package: "django",
			Version: "1.0", Path: "files/django/Django-1.0.ZIP"}},
	}
	a := newAdapter(t)
	for _, tt := range tests {
		for _, method := range []string{"GET", "HEAD"} {
			got, err := a.Parse(method, tt.path, tt.accept)
			if err != nil {
				t.Fatalf("Parse(%q): %v", tt.path, err)
			}
			if got != tt.want {
				t.Errorf("Parse(%q) =\n%+v\nwant\n%+v", tt.path, got, tt.want)
			}
		}
	}
}

func TestParseRefused(t *testing.T) {
	tests := []struct{ name, method, path, msg string }{
		{"method", "POST", "simple/requests/", "GET and HEAD"},
		{"empty", "GET", "", "not a request"},
		{"other prefix", "GET", "pypi/requests/json", "not a request"},
		{"no slash", "GET", "simple/requests", "with a slash at the end"},
		{"no root slash", "GET", "simple", "not a request"},
		{"deeper", "GET", "simple/requests/x/", "with a slash at the end"},
		{"not normalized", "GET", "simple/Requests/", "ask for simple/requests/"},
		{"underscore", "GET", "simple/zope_interface/", "ask for simple/zope-interface/"},
		{"leading dash", "GET", "simple/-x/", "not a valid Python project name"},
		{"double dash", "GET", "simple/a--b/", "ask for simple/a-b/"},
		{"dot only", "GET", "simple/./", "not a valid Python project name"},
		{"space", "GET", "simple/a b/", "not a valid Python project name"},
		{"too long", "GET", "simple/" + strings.Repeat("a", maxPathLen) + "/", "longer than"},
		{"long name", "GET", "simple/" + strings.Repeat("a", maxNameLen+1) + "/", "not a valid"},
		{"files root", "GET", "files/", "files/<normalized project>/<file name>"},
		{"file without project", "GET", "files/requests", "files/<normalized project>/<file name>"},
		{"file project not normalized", "GET", "files/Requests/requests-1.0.tar.gz", "normalized project"},
		{"file of another project", "GET", "files/requests/flask-1.0.tar.gz", "another project"},
		{"file traversal", "GET", "files/requests/../requests-1.0.tar.gz", "only ASCII letters"},
		{"file subdirectory", "GET", "files/requests/a/requests-1.0.tar.gz", "only ASCII letters"},
		{"file backslash", "GET", "files/requests/..\\requests-1.0.tar.gz", "only ASCII letters"},
		{"file percent", "GET", "files/requests/requests-1.0%2etar.gz", "only ASCII letters"},
		{"file hidden", "GET", "files/requests/.requests-1.0.tar.gz", "only ASCII letters"},
		{"file egg", "GET", "files/requests/requests-2.23.0-py2.7.egg", "neither a wheel"},
		{"file bad version", "GET", "files/requests/requests-latest.tar.gz", "not a valid version"},
		{"metadata of nothing", "GET", "files/requests/.metadata", "only ASCII letters"},
		{"metadata twice", "GET", "files/requests/requests-1.0.tar.gz.metadata.metadata", "neither a wheel"},
	}
	a := newAdapter(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := a.Parse(tt.method, tt.path, "")
			wantCode(t, err, ecosystem.CodeNotFound)
			if !strings.Contains(err.Error(), tt.msg) {
				t.Fatalf("error %q does not say %q", err, tt.msg)
			}
		})
	}
}

func TestReparse(t *testing.T) {
	a := newAdapter(t)
	req, err := a.Parse("GET", "files/requests/requests-2.34.2.tar.gz", "")
	if err != nil {
		t.Fatal(err)
	}
	bad := req
	bad.Version = "2.0"
	if _, err := a.reparse(bad); err == nil {
		t.Fatal("reparse accepted a request whose version differs from its path")
	}
	bad = req
	bad.Path = "simple/"
	if _, err := a.reparse(bad); err == nil {
		t.Fatal("reparse accepted a request whose package differs from its path")
	}
	bad.Path = "nothing"
	if _, err := a.reparse(bad); err == nil {
		t.Fatal("reparse accepted an unknown path")
	}
}

func TestNegotiate(t *testing.T) {
	tests := []struct{ accept, want string }{
		{"", MediaText},
		{"*/*", MediaText},
		{"application/*", MediaHTML},
		{pipAccept, MediaJSON},
		{"application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01",
			MediaJSON},
		{"text/html", MediaText},
		{"TEXT/HTML", MediaText},
		{"application/vnd.pypi.simple.v1+html", MediaHTML},
		{"application/vnd.pypi.simple.latest+json", MediaJSON},
		{"application/vnd.pypi.simple.latest+html", MediaHTML},
		{"application/json", MediaText},
		{"application/vnd.pypi.simple.v2+json", MediaText},
		{"*/*, text/html;q=0", MediaHTML},
		{"*/*;q=0.5, application/vnd.pypi.simple.v1+json", MediaJSON},
		{"application/vnd.pypi.simple.v1+json;q=0, */*", MediaText},
		{"text/html;q=0.5, application/vnd.pypi.simple.v1+json;q=0.5", MediaText},
		{"text/html;q=0, application/*;q=0", MediaText},
		{"text/*;q=0.9, application/vnd.pypi.simple.v1+json;q=0.95", MediaJSON},
		{"application/vnd.pypi.simple.v1+json;q=1.0", MediaJSON},
		{"application/vnd.pypi.simple.v1+json;q=1.5, text/html;q=0.001", MediaText},
		{"application/vnd.pypi.simple.v1+json;q=0.1234, text/html;q=0.001", MediaText},
		{"application/vnd.pypi.simple.v1+json;q=x, text/html;q=0.001", MediaText},
		{"application/vnd.pypi.simple.v1+json;q=-0.1, text/html;q=0.001", MediaText},
		{"application/vnd.pypi.simple.v1+json;Q=0.2, text/html;q=0.1", MediaJSON},
		{"application/vnd.pypi.simple.v1+json;q=1., text/html;q=0.5", MediaJSON},
		{"application/vnd.pypi.simple.v1+json, text/html", MediaText},
		{"application/vnd.pypi.simple.v1+json;level=1, text/html;q=0.5", MediaJSON},
		{strings.Repeat("image/png, ", maxAcceptRanges) + "application/vnd.pypi.simple.v1+json", MediaText},
	}
	for _, tt := range tests {
		if got := negotiate(tt.accept); got != tt.want {
			t.Errorf("negotiate(%q) = %q, want %q", tt.accept, got, tt.want)
		}
	}
}

func TestParseQ(t *testing.T) {
	tests := []struct {
		in   string
		want int
		ok   bool
	}{
		{"1", 1000, true}, {"1.000", 1000, true}, {"0", 0, true}, {"0.5", 500, true}, {"0.01", 10, true},
		{"1.001", 0, false}, {"2", 0, false}, {"", 0, false}, {"0.+5", 0, false}, {"0.-5", 0, false},
		{".5", 0, false}, {"0.5000", 0, false},
	}
	for _, tt := range tests {
		got, ok := parseQ(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("parseQ(%q) = %d, %v, want %d, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}
