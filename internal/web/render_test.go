// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// fakeText writes a key and its arguments in place of a translation, so a test sees which text a page asked for.
type fakeText struct{ lang string }

func (f fakeText) Lang() string { return f.lang }

func (f fakeText) Name() string { return "name-" + f.lang }

func (f fakeText) T(key string, args map[string]string) string {
	var b strings.Builder
	b.WriteString(f.lang + ":" + key)
	for _, k := range slices.Sorted(maps.Keys(args)) {
		b.WriteString(" " + k + "=" + args[k])
	}
	return b.String()
}

var testTexts = []Text{fakeText{"en"}, fakeText{"de"}}

// testPages are the pages of a test UI.
var testPages = fstest.MapFS{
	"pages/home.html":   {Data: []byte(`{{define "content"}}<p id="data">{{.Data}}</p>{{end}}`)},
	"pages/broken.html": {Data: []byte(`{{define "content"}}{{.Data.Missing}}{{end}}`)},
	"other.html":        {Data: []byte(`not a page of the folder`)},
}

func newTestRenderer(t *testing.T) *Renderer {
	t.Helper()
	r, err := NewRenderer(testPages, "pages", testTexts, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func render(r *Renderer, p Page) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.Render(w, p)
	return w
}

// checkSecure fails when an answer lacks the security headers or the CSP allows an unsafe source.
func checkSecure(t *testing.T, name string, h http.Header) {
	t.Helper()
	csp := h.Get("Content-Security-Policy")
	if csp != CSP || strings.Contains(csp, "unsafe") || !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("%s: Content-Security-Policy %q", name, csp)
	}
	for k, want := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
		"Referrer-Policy": "no-referrer", "Cross-Origin-Opener-Policy": "same-origin"} {
		if got := h.Get(k); got != want {
			t.Errorf("%s: %s = %q, want %q", name, k, got, want)
		}
	}
}

func TestRender(t *testing.T) {
	r := newTestRenderer(t)
	w := render(r, Page{Name: "home", Lang: "de", FromHeader: true, Admin: true, Viewer: &Viewer{Name: "bob",
		Role: "admin"}, Nav: []NavItem{{"common.nav.dashboard", "/"}, {"common.nav.users", "/users"}}, Path: "/",
		Data: "hello"})
	body := w.Body.String()
	checkSecure(t, "page", w.Header())
	if w.Code != http.StatusOK || w.Header().Get("Content-Language") != "de" ||
		w.Header().Get("Vary") != "Accept-Language" || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("headers: %d %v", w.Code, w.Header())
	}
	for _, want := range []string{`<html lang="de">`, `<a class="brand" href="/">de:common.brand-admin</a>`,
		`<bdi>bob</bdi><span class="role">admin</span>`, `<a href="/" aria-current="page">de:common.nav.dashboard</a>`,
		`<a href="/users">de:common.nav.users</a>`, `<p id="data">hello</p>`, `action="/logout"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q:\n%s", want, body)
		}
	}
	w = render(r, Page{Name: "home", Lang: "fr", Status: http.StatusTeapot})
	if w.Code != http.StatusTeapot || w.Header().Get("Content-Language") != "en" || w.Header().Get("Vary") != "" ||
		!strings.Contains(w.Body.String(), "en:common.brand<") || strings.Contains(w.Body.String(), "<nav>") ||
		strings.Contains(w.Body.String(), "/logout") {
		t.Errorf("an unknown language, no viewer: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
}

// TestRenderEscapes checks that values from outside mirror are escaped wherever a page puts them.
func TestRenderEscapes(t *testing.T) {
	r := newTestRenderer(t)
	evil := `<script>alert(1)</script>"'&`
	w := render(r, Page{Name: "home", Lang: "en", Viewer: &Viewer{Name: evil, Role: evil}, Data: evil})
	body := w.Body.String()
	if strings.Contains(body, "<script>alert") || strings.Count(body, "&lt;script&gt;alert(1)&lt;/script&gt;") != 3 {
		t.Errorf("not escaped:\n%s", body)
	}
	w = render(r, Page{Name: "login", Lang: "en", Data: Login{LocalForm: true, Name: `"><script>x</script>`,
		UserWebURL: "javascript:alert(1)"}})
	body = w.Body.String()
	if strings.Contains(body, "<script>x") || strings.Contains(body, "javascript:") ||
		!strings.Contains(body, `value="&#34;&gt;&lt;script&gt;x&lt;/script&gt;"`) {
		t.Errorf("the login page is not escaped:\n%s", body)
	}
}

func TestRenderErrors(t *testing.T) {
	r := newTestRenderer(t)
	for _, name := range []string{"broken", "nothing"} {
		w := render(r, Page{Name: name, Lang: "en", Data: "x"})
		if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "<html") {
			t.Errorf("%s: %d %q", name, w.Code, w.Body)
		}
		checkSecure(t, name, w.Header())
	}
}

func TestNewRendererErrors(t *testing.T) {
	if _, err := NewRenderer(nil, "", nil, nil); err == nil {
		t.Error("no language: no error")
	}
	if _, err := NewRenderer(nil, "", testTexts, nil); err != nil {
		t.Errorf("no pages of the UI: %v", err)
	}
	for name, fsys := range map[string]fstest.MapFS{
		"a second login page": {"p/login.html": {Data: []byte(`{{define "content"}}{{end}}`)}},
		"a template error":    {"p/bad.html": {Data: []byte(`{{define "content"}}{{.Data}{{end}}`)}},
		"an unknown function": {"p/bad.html": {Data: []byte(`{{define "content"}}{{nofunc}}{{end}}`)}},
	} {
		if _, err := NewRenderer(fsys, "p", testTexts, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := NewRenderer(fstest.MapFS{}, "[", testTexts, nil); err == nil {
		t.Error("a bad folder pattern: no error")
	}
}

func TestFuncs(t *testing.T) {
	f := funcs(fakeText{"en"})
	tf := f["t"].(func(string, ...string) string)
	if got := tf("k", "a", "1", "b"); got != "en:k a=1 b=" {
		t.Errorf("t with a name without a value = %q", got)
	}
	if got := tf("k"); got != "en:k" {
		t.Errorf("t without arguments = %q", got)
	}
	got := f["msg"].(func(Message) []Part)(Message{Key: "k", Args: []string{"n", "2", "m", "<b>"}})
	want := []Part{{Text: "en:k m="}, {Text: "<b>", Value: true}, {Text: " n="}, {Text: "2", Value: true}}
	if !slices.Equal(got, want) {
		t.Errorf("msg = %+v, want %+v", got, want)
	}
}

func TestPlainAndSecure(t *testing.T) {
	w := httptest.NewRecorder()
	Secure(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	checkSecure(t, "redirect", w.Header())
	w = httptest.NewRecorder()
	Plain(w, http.StatusNotFound, "not found")
	checkSecure(t, "plain", w.Header())
	if w.Code != http.StatusNotFound || w.Body.String() != "not found\n" ||
		w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("Plain: %d %q %v", w.Code, w.Body, w.Header())
	}
}
