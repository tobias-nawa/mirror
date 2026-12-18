// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

const mirrorBase = "https://mirror.example.org:6477/pypi/pypi-org/"

func render(t *testing.T, a *Adapter, path, accept string, md ecosystem.Metadata, hidden map[string]bool) (string,
	error) {
	t.Helper()
	req, err := a.Parse("GET", path, accept)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	err = a.Render(&b, req, md, hidden, mirrorBase)
	return b.String(), err
}

func TestRenderJSON(t *testing.T) {
	a := newAdapter(t)
	md := ecosystem.Metadata{Raw: []byte(requestsPage(t))}
	got, err := render(t, a, "simple/requests/", pipAccept, md, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"meta":{"api-version":"1.1"},"name":"requests","files":[` +
		`{"filename":"requests-0.2.0.tar.gz","url":"` + mirrorBase + `files/requests/requests-0.2.0.tar.gz",` +
		`"hashes":{"sha256":"` + oldSum + `"},"size":5533,"upload-time":"2011-02-14T08:49:42.64166Z"},` +
		`{"filename":"requests-2.34.2-py3-none-any.whl","url":"` + mirrorBase +
		`files/requests/requests-2.34.2-py3-none-any.whl","hashes":{"sha256":"` + whlHash + `"},` +
		`"requires-python":"\u003e=3.10","core-metadata":{"sha256":"` + metaHash + `"},"size":73075,` +
		`"upload-time":"2026-05-14T19:25:26.443Z"},` +
		`{"filename":"requests-2.34.2.tar.gz","url":"` + mirrorBase + `files/requests/requests-2.34.2.tar.gz",` +
		`"hashes":{"sha256":"` + sdistSum + `"},"requires-python":"\u003e=3.10","yanked":"Yanked due to a bug",` +
		`"size":142856,"upload-time":"2026-05-14T19:25:27.735762Z"}],"versions":["0.2.0","2.34.2"]}`
	if got != want {
		t.Fatalf("JSON =\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(got, "pythonhosted") || strings.Contains(got, "provenance") {
		t.Fatal("the page names the upstream host")
	}
}

func TestRenderHTML(t *testing.T) {
	a := newAdapter(t)
	md := ecosystem.Metadata{Raw: []byte(requestsPage(t))}
	got, err := render(t, a, "simple/requests/", "text/html", md, map[string]bool{"0.2.0": true})
	if err != nil {
		t.Fatal(err)
	}
	want := `<!DOCTYPE html>
<html>
  <head>
    <meta name="pypi:repository-version" content="1.1">
    <title>Links for requests</title>
  </head>
  <body>
    <h1>Links for requests</h1>
    <a href="` + mirrorBase + `files/requests/requests-2.34.2-py3-none-any.whl#sha256=` + whlHash +
		`" data-requires-python="&gt;=3.10" data-core-metadata="sha256=` + metaHash +
		`">requests-2.34.2-py3-none-any.whl</a><br>
    <a href="` + mirrorBase + `files/requests/requests-2.34.2.tar.gz#sha256=` + sdistSum +
		`" data-requires-python="&gt;=3.10" data-yanked="Yanked due to a bug">requests-2.34.2.tar.gz</a><br>
  </body>
</html>
`
	if got != want {
		t.Fatalf("HTML =\n%s\nwant\n%s", got, want)
	}
}

func TestRenderHidden(t *testing.T) {
	a := newAdapter(t)
	md := ecosystem.Metadata{Raw: []byte(requestsPage(t))}
	tests := []struct {
		name    string
		hidden  map[string]bool
		files   []string
		missing []string
	}{
		{"version", map[string]bool{"2.34.2": true}, []string{"requests-0.2.0.tar.gz"},
			[]string{"2.34.2"}},
		{"one file", map[string]bool{"files/requests/requests-2.34.2.tar.gz": true},
			[]string{"requests-0.2.0.tar.gz", "requests-2.34.2-py3-none-any.whl"}, []string{"requests-2.34.2.tar.gz"}},
		{"core metadata", map[string]bool{"files/requests/requests-2.34.2-py3-none-any.whl.metadata": true},
			[]string{"requests-2.34.2-py3-none-any.whl"}, []string{"core-metadata"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := render(t, a, "simple/requests/", pipAccept, md, tt.hidden)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tt.files {
				if !strings.Contains(got, `"filename":"`+s+`"`) {
					t.Errorf("%s is not listed", s)
				}
			}
			for _, s := range tt.missing {
				if strings.Contains(got, s) {
					t.Errorf("%s is listed", s)
				}
			}
		})
	}
}

func TestRenderAllHidden(t *testing.T) {
	a := newAdapter(t)
	md := ecosystem.Metadata{Raw: []byte(requestsPage(t))}
	for _, accept := range []string{pipAccept, "text/html"} {
		got, err := render(t, a, "simple/requests/", accept, md, map[string]bool{"0.2.0": true, "2.34.2": true})
		if !errors.Is(err, ecosystem.ErrHidden) || got != "" {
			t.Fatalf("Render = %q, %v, want ErrHidden and nothing written", got, err)
		}
	}
}

// TestRenderEdgeCases covers a page with no files, a file without a sha256, which is never offered, and a file of
// unknown size, which lowers the API version to 1.0.
func TestRenderEdgeCases(t *testing.T) {
	a := newAdapter(t)
	tests := []struct {
		name, doc, want string
	}{
		{"no files", pageDoc(t, "foo"), `{"meta":{"api-version":"1.1"},"name":"foo","files":[],"versions":[]}`},
		{"no sha256", pageDoc(t, "foo", fileEntry("foo-1.0.tar.gz", "", "2026-01-01T00:00:00Z")),
			`{"meta":{"api-version":"1.1"},"name":"foo","files":[],"versions":[]}`},
		{"no size and no time", pageDoc(t, "foo", fileEntry("foo-1.0.tar.gz", oldSum, "x").with("size", nil).
			with("requires-python", nil).with("yanked", true)),
			`{"meta":{"api-version":"1.0"},"name":"foo","files":[{"filename":"foo-1.0.tar.gz","url":"` + mirrorBase +
				`files/foo/foo-1.0.tar.gz","hashes":{"sha256":"` + oldSum + `"},"yanked":true}],"versions":["1.0"]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := render(t, a, "simple/foo/", pipAccept, ecosystem.Metadata{Raw: []byte(tt.doc)}, nil)
			if err != nil || got != tt.want {
				t.Fatalf("Render = %s, %v, want\n%s", got, err, tt.want)
			}
		})
	}
}

func TestRenderEscapes(t *testing.T) {
	a := newAdapter(t)
	doc := pageDoc(t, "foo", fileEntry("foo-1.0.tar.gz", oldSum, "2026-01-01T00:00:00Z").
		with("requires-python", "<3,>=2").with("yanked", `"><script>alert(1)</script>&'`+"\u00e9"))
	got, err := render(t, a, "simple/foo/", "text/html", ecosystem.Metadata{Raw: []byte(doc)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := `data-requires-python="&lt;3,&gt;=2" ` +
		`data-yanked="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&amp;&#39;&#233;"`
	if !strings.Contains(got, want) {
		t.Fatalf("HTML =\n%s\ndoes not hold\n%s", got, want)
	}
	for _, c := range []byte(got) {
		if c > '~' {
			t.Fatalf("HTML holds the byte %#x", c)
		}
	}
}

func TestRenderRoot(t *testing.T) {
	a := newAdapter(t)
	got, err := render(t, a, "simple/", pipAccept, ecosystem.Metadata{}, nil)
	if err != nil || got != `{"meta":{"api-version":"1.1"},"projects":[]}` {
		t.Fatalf("Render(simple/, JSON) = %s, %v", got, err)
	}
	got, err = render(t, a, "simple/", "", ecosystem.Metadata{}, nil)
	if err != nil || !strings.HasPrefix(got, "<!DOCTYPE html>") || strings.Contains(got, "<a ") {
		t.Fatalf("Render(simple/, HTML) = %s, %v", got, err)
	}
}

func TestRenderErrors(t *testing.T) {
	a := newAdapter(t)
	md := ecosystem.Metadata{Raw: []byte(requestsPage(t))}
	project, err := a.Parse("GET", "simple/requests/", pipAccept)
	if err != nil {
		t.Fatal(err)
	}
	file, err := a.Parse("GET", "files/requests/requests-2.34.2.tar.gz", "")
	if err != nil {
		t.Fatal(err)
	}
	file.Form = MediaJSON
	noForm := project
	noForm.Form = ""
	mismatch := project
	mismatch.Package = "flask"
	tests := []struct {
		name string
		req  ecosystem.Request
		md   ecosystem.Metadata
		base string
	}{
		{"file", file, md, mirrorBase},
		{"no form", noForm, md, mirrorBase},
		{"mismatch", mismatch, md, mirrorBase},
		{"relative base", project, md, "/pypi/pypi-org/"},
		{"javascript base", project, md, "javascript:alert(1)//"},
		{"broken raw", project, ecosystem.Metadata{Raw: []byte("{")}, mirrorBase},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := a.Render(&b, tt.req, tt.md, nil, tt.base); err == nil || b.Len() != 0 {
				t.Fatalf("Render = %q, %v, want an error and nothing written", b.String(), err)
			}
		})
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errBroken }

func TestRenderWriteError(t *testing.T) {
	a := newAdapter(t)
	req, err := a.Parse("GET", "simple/", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Render(failWriter{}, req, ecosystem.Metadata{}, nil, mirrorBase); !errors.Is(err, errBroken) {
		t.Fatalf("Render = %v, want the write error", err)
	}
}
