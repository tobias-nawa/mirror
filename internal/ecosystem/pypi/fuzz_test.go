// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// FuzzParse feeds request paths to Parse. Whatever it accepts must be rebuilt byte for byte from the checked
// values, so no byte of the client reaches an upstream request or a URL unchecked.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"simple/", "simple/requests/", "simple/Requests/", "files/requests/requests-2.34.2-py3-none-any.whl",
		"files/requests/requests-2.34.2-py3-none-any.whl.metadata", "files/python-dateutil/python-dateutil-2.8.2.tar.gz",
		"files/requests/../x.tar.gz", "simple/a\x00b/", "files/foo/Foo-1!2.0+local.zip",
	} {
		f.Add(s)
	}
	a := newAdapter(f)
	f.Fuzz(func(t *testing.T, path string) {
		req, err := a.Parse("GET", path, "")
		if err != nil {
			return
		}
		tg, err := a.parsePath(path)
		if err != nil || tg.path() != path {
			t.Fatalf("Parse accepted %q, which rebuilds as %q (%v)", path, tg.path(), err)
		}
		if req.Package != "" && !validProject(req.Package) {
			t.Fatalf("accepted project %q", req.Package)
		}
		if req.Kind == ecosystem.KindFile {
			if !validFilename(tg.filename) {
				t.Fatalf("accepted file name %q", tg.filename)
			}
			if v, ok := normalizeVersion(req.Version); !ok || v != req.Version {
				t.Fatalf("version %q is not normalized", req.Version)
			}
		}
		if strings.ContainsAny(path, "\x00\\%?# ") {
			t.Fatalf("accepted %q", path)
		}
	})
}

// FuzzNegotiate feeds Accept headers to negotiate, which must always pick one of the three media types.
func FuzzNegotiate(f *testing.F) {
	for _, s := range []string{"", "*/*", pipAccept, "text/html;q=0", "application/*;q=0.5, */*;q=0.1", "a/b;q=1.;;,"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, accept string) {
		switch negotiate(accept) {
		case MediaJSON, MediaHTML, MediaText:
		default:
			t.Fatalf("negotiate(%q) = %q", accept, negotiate(accept))
		}
	})
}

// FuzzNormalizeVersion feeds version strings to normalizeVersion. A normal form is stable and has no upper case.
func FuzzNormalizeVersion(f *testing.F) {
	for _, s := range []string{"1.0", "v1.0RC1", "1!2.0.post1.dev2+Local-1", "1.0-1", "09.00", "1.0-"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, ok := normalizeVersion(s)
		if !ok {
			return
		}
		again, ok := normalizeVersion(v)
		if !ok || again != v || strings.ToLower(v) != v {
			t.Fatalf("normalizeVersion(%q) = %q, which normalizes to %q", s, v, again)
		}
	})
}

// FuzzPage feeds upstream project pages to the parser and the renderer. Every accepted file must be one the
// adapter can serve, the JSON answer must be valid JSON that names only mirror URLs, and the HTML answer must be
// ASCII with no markup that came from the upstream.
func FuzzPage(f *testing.F) {
	f.Add([]byte(requestsPage(f)))
	f.Add([]byte(pageDoc(f, "foo", fileEntry("foo-1.0.tar.gz", oldSum, "x").with("url", "../../p/foo-1.0.tar.gz").
		with("yanked", "<a href=x>\x1b</a>").with("requires-python", "<4"))))
	f.Add([]byte(`{"meta":{"api-version":"1.0"},"name":"foo","files":[{"filename":"foo-1.0.zip","url":"//x/y"}]}`))
	a := newAdapter(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		files, err := a.parsePage(data, "foo")
		if err != nil {
			return
		}
		for _, file := range files {
			if v, err := a.fileVersion("foo", file.filename); err != nil || v != file.version {
				t.Fatalf("accepted file %q", file.filename)
			}
			if file.source == "" || strings.Contains(file.source, "#") || strings.HasPrefix(file.source, "../") {
				t.Fatalf("accepted source %q", file.source)
			}
		}
		n := checkJSONPage(t, a, data)
		checkHTMLPage(t, a, data, n)
	})
}

// checkJSONPage renders data as JSON, checks that it is valid and names only mirror URLs, and returns the number
// of files.
func checkJSONPage(t *testing.T, a *Adapter, data []byte) int {
	var b bytes.Buffer
	req := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "foo", Path: "simple/foo/", Form: MediaJSON}
	if err := a.Render(&b, req, ecosystem.Metadata{Raw: data}, nil, mirrorBase); err != nil {
		t.Fatal(err)
	}
	var page jsonPage
	if err := json.Unmarshal(b.Bytes(), &page); err != nil {
		t.Fatalf("invalid JSON %s: %v", b.Bytes(), err)
	}
	for _, file := range page.Files {
		if !strings.HasPrefix(file.URL, mirrorBase+"files/foo/") {
			t.Fatalf("URL %q does not point to mirror", file.URL)
		}
	}
	return len(page.Files)
}

// checkHTMLPage renders data as HTML and checks that it has one link per file and only printable ASCII.
func checkHTMLPage(t *testing.T, a *Adapter, data []byte, files int) {
	var b bytes.Buffer
	req := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "foo", Path: "simple/foo/", Form: MediaText}
	if err := a.Render(&b, req, ecosystem.Metadata{Raw: data}, nil, mirrorBase); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(b.String(), "<a "); n != files {
		t.Fatalf("HTML has %d links for %d files", n, files)
	}
	for _, c := range b.Bytes() {
		if c > '~' || c < ' ' && c != '\n' {
			t.Fatalf("HTML holds the byte %#x", c)
		}
	}
}

// FuzzResolveSource feeds file URLs to resolveSource. An accepted source is an http or https URL or a path that
// stays below the upstream URL.
func FuzzResolveSource(f *testing.F) {
	for _, s := range []string{filesURL + "x.whl", "../../x.whl", "/x", "//h/x", "../../../x", "https://u@h/x", "x?y#z"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		src, ok := resolveSource("foo", raw)
		if !ok {
			return
		}
		lower := strings.ToLower(src)
		abs := strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://")
		// A query may hold any text, "://" included; the path decides where the core goes.
		p, _, _ := strings.Cut(src, "?")
		if !abs && (strings.HasPrefix(p, "/") || strings.HasPrefix(p, "../") || p == ".." ||
			strings.Contains(p, "://")) {
			t.Fatalf("resolveSource(%q) = %q", raw, src)
		}
		if strings.Contains(src, "#") || strings.ContainsAny(src, "\x00\r\n") {
			t.Fatalf("resolveSource(%q) = %q", raw, src)
		}
	})
}
