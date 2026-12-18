// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// FuzzParse feeds request paths to Parse. Whatever it accepts must be a checked module path and version whose
// encoded form is the path itself, so no byte of the client reaches the upstream unchecked.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"golang.org/x/text/@v/list", "golang.org/x/text/@latest", "github.com/!burnt!sushi/toml/@v/v1.3.2.zip",
		"example.com/m/v2/@v/v2.0.0.info", "gopkg.in/yaml.v3/@v/v3.0.1.mod", "example.com/m/@v/v1.0.0-!r!c1.info",
		"github.com/docker/docker/@v/v20.10.24+incompatible.mod", "sumdb/sum.golang.org/supported",
		"golang.org/../x/@v/list", "example.com/m\x00/@v/list", "example.com/m/@v/v0.0.0-20191109021931-daa7c04131f5.zip",
	} {
		f.Add(s)
	}
	a := New(Options{})
	f.Fuzz(func(t *testing.T, path string) {
		req, err := a.Parse("GET", path, "")
		if err != nil {
			return
		}
		tg, err := parsePath(path)
		if err != nil {
			t.Fatalf("Parse accepted %q, parsePath did not: %v", path, err)
		}
		if tg.source() != path {
			t.Fatalf("upstream source %q differs from the path %q", tg.source(), path)
		}
		if _, err := checkModulePath(req.Package); err != nil {
			t.Fatalf("accepted module path %q: %v", req.Package, err)
		}
		if req.Version != "" {
			if _, ok := parseVersion(req.Version); !ok {
				t.Fatalf("accepted version %q", req.Version)
			}
		}
		// "a..b" is a valid element (https://go.dev/ref/mod#go-mod-file-ident); "." and ".." are not.
		for _, e := range strings.Split(req.Package, "/") {
			if e == "." || e == ".." {
				t.Fatalf("accepted the element %q in %q", e, path)
			}
		}
		if strings.ContainsAny(path, "\x00\\%") {
			t.Fatalf("accepted %q", path)
		}
	})
}

// FuzzParseList feeds @v/list documents to the parser. Every version it returns must be canonical, fit the major
// version, appear once, and hold no space or line feed that could add a line to the rendered list.
func FuzzParseList(f *testing.F) {
	f.Add([]byte("v1.0.0\nv1.1.0 2020-01-01T00:00:00Z\n\nv2.0.0\nv1.0.0\n"), "")
	f.Add([]byte("v2.0.0\r\nv2.0.0+incompatible\n"), "/v2")
	f.Add([]byte("\x00v1.0.0\xff\n"), "")
	f.Fuzz(func(t *testing.T, data []byte, major string) {
		if major != "" && major != "/v2" {
			major = ""
		}
		list, err := parseList(data, major)
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for _, v := range list {
			sv, ok := parseVersion(v)
			if !ok || !checkMajor(sv, v, major) || seen[v] || strings.ContainsAny(v, " \t\r\n") {
				t.Fatalf("parseList returned %q", v)
			}
			seen[v] = true
		}
		var b strings.Builder
		md := ecosystem.Metadata{}
		for _, v := range list {
			md.Versions = append(md.Versions, ecosystem.Version{Version: v})
		}
		if err := renderList(&b, md, nil); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(b.String(), "\n"); got != len(list) {
			t.Fatalf("rendered %d lines for %d versions", got, len(list))
		}
	})
}

// FuzzParseInfo feeds .info documents to the parser. An accepted document names the version that was asked for.
func FuzzParseInfo(f *testing.F) {
	f.Add([]byte(infoDoc("v1.0.0", "2026-12-15T17:53:12Z")), "v1.0.0")
	f.Add([]byte(`{"Version":"v1.0.0"}`), "v1.0.0")
	f.Add([]byte(`{"version":"v1.0.0","time":"2026-12-15T17:53:12.5+02:00"}`), "")
	f.Add([]byte(`null`), "")
	f.Fuzz(func(t *testing.T, data []byte, want string) {
		in, err := parseInfo(data, want)
		if err != nil {
			return
		}
		if want != "" && in.Version != want {
			t.Fatalf("parseInfo(%q, %q) returned version %q", data, want, in.Version)
		}
		if !in.Time.IsZero() && in.Time.Location().String() != "UTC" {
			t.Fatalf("time %v is not in UTC", in.Time)
		}
	})
}

// FuzzParseRecord feeds checksum database records to the parser. An accepted value is a base64 SHA-256.
func FuzzParseRecord(f *testing.F) {
	f.Add([]byte("example.com/m v1.0.0 h1:"+zipH1+"\nexample.com/m v1.0.0/go.mod h1:"+modH1+"\n"), "example.com/m",
		"v1.0.0")
	f.Add([]byte("example.com/m v1.0.0 h2:x\n"), "example.com/m", "v1.0.0")
	f.Fuzz(func(t *testing.T, data []byte, module, version string) {
		zip, mod, err := parseRecord(data, module, version)
		if err != nil {
			return
		}
		for _, v := range []string{zip, mod} {
			if v != "" && !validH1(v) {
				t.Fatalf("parseRecord returned %q", v)
			}
		}
	})
}
