// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"encoding/base64"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestRouting(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		status int
		core   bool // the core is called
	}{
		{"package request", "GET", "/go/main/example.com/m/@v/list", 200, true},
		{"head", "HEAD", "/go/main/example.com/m/@v/list", 200, true},
		{"second type", "GET", "/npm/npmjs/left-pad", 200, true},
		{"empty rest goes to the core", "GET", "/go/main/", 200, true},
		{"mirror name with dash and digits", "GET", "/go/go-proxy-2/x", 200, true},
		{"query is ignored", "GET", "/go/main/x?y=1", 200, true},
		{"root", "GET", "/", 404, false},
		{"type only", "GET", "/go", 404, false},
		{"type and slash", "GET", "/go/", 404, false},
		{"no slash after mirror", "GET", "/go/main", 404, false},
		{"unknown type", "GET", "/pypi/main/x", 404, false},
		{"type in upper case", "GET", "/GO/main/x", 404, false},
		{"post", "POST", "/go/main/x", 405, false},
		{"put", "PUT", "/go/main/x", 405, false},
		{"delete", "DELETE", "/go/main/x", 405, false},
		{"options", "OPTIONS", "/go/main/x", 405, false},
		{"post on unknown type", "POST", "/admin/main/x", 404, false},
		{"empty mirror", "GET", "/go//x", 404, false},
		{"upper-case mirror", "GET", "/go/Main/x", 404, false},
		{"leading dash", "GET", "/go/-main/x", 404, false},
		{"trailing dash", "GET", "/go/main-/x", 404, false},
		{"dot in mirror", "GET", "/go/../x", 404, false},
		// Type and mirror come from the escaped path, so an encoded byte in them is refused.
		{"encoded slash in mirror", "GET", "/go/a%2Fb/x", 404, false},
		{"encoded slash in type", "GET", "/go%2Fmain/x/y", 404, false},
		{"encoded letter in mirror", "GET", "/go/m%61in/x", 404, false},
		{"encoded letter in type", "GET", "/g%6F/main/x", 404, false},
		{"encoded dots in mirror", "GET", "/go/pub%2F..%2Fpriv/x", 404, false},
		{"mirror too long", "GET", "/go/" + strings.Repeat("a", 64) + "/x", 404, false},
		{"mirror of 63", "GET", "/go/" + strings.Repeat("a", 63) + "/x", 200, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, core := newFake(nil)
			w := do(h, tc.method, tc.target)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d; body %q", w.Code, tc.status, w.Body.String())
			}
			if called := core.count() == 1; called != tc.core {
				t.Fatalf("core called: %v, want %v", called, tc.core)
			}
			checkCommon(t, w)
			if tc.status == 405 && w.Header().Get("Allow") != "GET, HEAD" {
				t.Fatalf("Allow = %q", w.Header().Get("Allow"))
			}
		})
	}
}

func TestRequestFields(t *testing.T) {
	h, core := newFake(nil)
	do(h, "GET", "/go/main/example.com/%21m%2Fx/@v/v1.0.0.zip?n=5&last=a%20b", "Accept", "a/b", "Accept", "c/d",
		"Authorization", "Bearer mirror_pull_1_abc")
	req := core.last(t)
	if req.Adapter.Type() != "go" || req.Mirror != "main" || req.Method != "GET" {
		t.Fatalf("request %+v", req)
	}
	if req.Path != "example.com/!m/x/@v/v1.0.0.zip" {
		t.Fatalf("path %q", req.Path)
	}
	if req.RawQuery != "n=5&last=a%20b" {
		t.Fatalf("query %q", req.RawQuery)
	}
	if req.Accept != "a/b, c/d" {
		t.Fatalf("accept %q", req.Accept)
	}
	if req.Token.Reveal() != "mirror_pull_1_abc" {
		t.Fatal("token not passed")
	}
}

func TestMirrorNameRefusedByAdapter(t *testing.T) {
	h, _ := newFake(nil)
	w := do(h, "GET", "/npm/Bad/x")
	if w.Code != 404 || w.Header().Get("Content-Type") != "text/x-fake" {
		t.Fatalf("got %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if !strings.HasPrefix(w.Body.String(), "not-found: ") {
		t.Fatalf("body %q", w.Body.String())
	}
}

func TestAuthorizationHeader(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cases := []struct {
		name   string
		header []string
		token  string
		ok     bool
	}{
		{"none", nil, "", true},
		{"bearer", []string{"Authorization", "Bearer tok"}, "tok", true},
		{"basic", []string{"Authorization", "Basic " + b64("token:tok")}, "tok", true},
		{"two headers", []string{"Authorization", "Bearer a", "Authorization", "Bearer b"}, "", false},
		{"unknown scheme", []string{"Authorization", "Token tok"}, "", false},
		{"empty", []string{"Authorization", ""}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, core := newFake(nil)
			w := do(h, "GET", "/go/main/x", tc.header...)
			if !tc.ok {
				if w.Code != 401 || core.count() != 0 {
					t.Fatalf("status %d, core calls %d; want 401 and none", w.Code, core.count())
				}
				got := w.Header().Values("WWW-Authenticate")
				if !slices.Equal(got, []string{`Bearer realm="mirror"`, `Basic realm="mirror"`}) ||
					!strings.HasPrefix(w.Body.String(), "unauthenticated: ") {
					t.Fatalf("challenges %q, body %q", got, w.Body.String())
				}
				checkCommon(t, w)
				return
			}
			if got := core.last(t).Token.Reveal(); got != tc.token {
				t.Fatalf("token %q, want %q", got, tc.token)
			}
		})
	}
}

func TestServe(t *testing.T) {
	cases := []struct {
		name   string
		method string
		answer Answer
		status int
		body   string
		ctype  string
		length string
	}{
		{"known length", "GET", Answer{Outcome: OutcomeServe, Body: body("abc"), ContentType: "application/zip",
			Length: 3}, 200, "abc", "application/zip", "3"},
		{"unknown length", "GET", Answer{Outcome: OutcomeServe, Body: body("abc"), ContentType: "text/plain",
			Length: -1}, 200, "abc", "text/plain", ""},
		{"no content type", "GET", Answer{Outcome: OutcomeServe, Body: body("abc"), Length: 3}, 200, "abc",
			octetStream, "3"},
		{"head sends no body", "HEAD", Answer{Outcome: OutcomeServe, Body: body("abc"), ContentType: "a/b",
			Length: 3}, 200, "", "a/b", "3"},
		{"head without body", "HEAD", Answer{Outcome: OutcomeServe, ContentType: "a/b", Length: 3}, 200, "",
			"a/b", "3"},
		{"get without body", "GET", Answer{Outcome: OutcomeServe, Length: 3}, 500, msgInternal, textPlain, ""},
		{"zero answer", "GET", Answer{}, 500, msgInternal, textPlain, ""},
		{"unknown outcome", "GET", Answer{Outcome: 99}, 500, msgInternal, textPlain, ""},
		{"refuse without code", "GET", Answer{Outcome: OutcomeRefuse}, 500, msgInternal, textPlain, ""},
		{"refuse", "GET", Answer{Outcome: OutcomeRefuse, Code: "cooldown-active", Message: "wait"}, 403,
			"cooldown-active: wait", "text/x-fake", ""},
		{"refuse head", "HEAD", Answer{Outcome: OutcomeRefuse, Code: "malware", Message: "no"}, 403, "",
			"text/x-fake", ""},
		{"unauthenticated", "GET", Answer{Outcome: OutcomeUnauthenticated}, 401, msgUnauthenticated, textPlain,
			""},
		{"denied", "GET", Answer{Outcome: OutcomeDenied}, 403, msgDenied, textPlain, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newFake(func(Request) Answer { return tc.answer })
			w := do(h, tc.method, "/go/main/x")
			if w.Code != tc.status || w.Body.String() != tc.body {
				t.Fatalf("got %d %q, want %d %q", w.Code, w.Body.String(), tc.status, tc.body)
			}
			if got := w.Header().Get("Content-Type"); got != tc.ctype {
				t.Fatalf("Content-Type %q, want %q", got, tc.ctype)
			}
			if tc.length != "" && w.Header().Get("Content-Length") != tc.length {
				t.Fatalf("Content-Length %q, want %q", w.Header().Get("Content-Length"), tc.length)
			}
			checkCommon(t, w)
		})
	}
}

func body(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }

func TestBodyIsClosed(t *testing.T) {
	outcomes := []Outcome{OutcomeServe, OutcomeRefuse, OutcomeDenied, 0}
	for _, o := range outcomes {
		rc := &closeRecorder{Reader: strings.NewReader("x")}
		h, _ := newFake(func(Request) Answer {
			return Answer{Outcome: o, Body: rc, Length: 1, Code: "malware"}
		})
		do(h, "GET", "/go/main/x")
		if !rc.closed {
			t.Fatalf("outcome %d: body not closed", o)
		}
	}
}

func TestStreamAborts(t *testing.T) {
	cases := []struct {
		name   string
		body   io.Reader
		length int64
	}{
		{"read error with unknown length", &errReader{data: "ab"}, -1},
		{"read error with known length", &errReader{data: "ab"}, 5},
		{"short body", strings.NewReader("ab"), 5},
		{"long body", strings.NewReader("abcdef"), 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newFake(func(Request) Answer {
				return Answer{Outcome: OutcomeServe, Body: io.NopCloser(tc.body), Length: tc.length}
			})
			defer func() {
				if r := recover(); r != http.ErrAbortHandler {
					t.Fatalf("recovered %v, want http.ErrAbortHandler", r)
				}
			}()
			do(h, "GET", "/go/main/x")
		})
	}
}

func TestRefuseReplyChecked(t *testing.T) {
	cases := []struct {
		name   string
		reply  ecosystem.Reply
		code   string
		status int
	}{
		{"404 for a block", ecosystem.Reply{Status: 404, Body: []byte("x")}, "cooldown-active", 500},
		{"410 for a block", ecosystem.Reply{Status: 410, Body: []byte("x")}, "malware", 500},
		{"200 for a block", ecosystem.Reply{Status: 200, Body: []byte("x")}, "malware", 500},
		{"600", ecosystem.Reply{Status: 600, Body: []byte("x")}, "malware", 500},
		{"401 needs a challenge", ecosystem.Reply{Status: 401, Body: []byte("x")}, "malware", 500},
		{"405 needs Allow", ecosystem.Reply{Status: 405, Body: []byte("x")}, "malware", 500},
		{"407 needs a challenge", ecosystem.Reply{Status: 407, Body: []byte("x")}, "malware", 500},
		{"429", ecosystem.Reply{Status: 429, Body: []byte("x")}, ecosystem.CodeUpstreamUnavailable, 429},
		{"404 for not-found", ecosystem.Reply{Status: 404, Body: []byte("x")}, ecosystem.CodeNotFound, 404},
		{"502", ecosystem.Reply{Status: 502, Body: []byte("x")}, ecosystem.CodeUpstreamUnavailable, 502},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply := tc.reply
			core := &fakeCore{answer: func(Request) Answer {
				return Answer{Outcome: OutcomeRefuse, Code: tc.code, Message: "m"}
			}}
			h := New(core, Options{Adapters: []ecosystem.Adapter{&fakeAdapter{typ: "go", reply: &reply}}})
			w := do(h, "GET", "/go/main/x")
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d", w.Code, tc.status)
			}
			if w.Code == 404 && w.Header().Get("Content-Type") != octetStream {
				t.Fatalf("Content-Type %q", w.Header().Get("Content-Type"))
			}
			checkCommon(t, w)
		})
	}
}

func TestNewPanics(t *testing.T) {
	core := &fakeCore{}
	cases := []struct {
		name string
		core Core
		ads  []ecosystem.Adapter
	}{
		{"nil core", nil, nil},
		{"nil adapter", core, []ecosystem.Adapter{nil}},
		{"empty type", core, []ecosystem.Adapter{&fakeAdapter{typ: ""}}},
		{"type with slash", core, []ecosystem.Adapter{&fakeAdapter{typ: "a/b"}}},
		{"upper-case type", core, []ecosystem.Adapter{&fakeAdapter{typ: "Go"}}},
		{"duplicate type", core, []ecosystem.Adapter{&fakeAdapter{typ: "go"}, &fakeAdapter{typ: "go"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("New did not panic")
				}
			}()
			New(tc.core, Options{Adapters: tc.ads})
		})
	}
}

// A refusal sends the notice header of the adapter when its name and value are safe, and never lets it replace a
// header that every answer has.
func TestRefuseNotice(t *testing.T) {
	cases := []struct {
		name, header, value, want string
		status                    int
	}{
		{"sent", "X-NuGet-Warning", "mirror: cooldown-active: wait 2 days", "mirror: cooldown-active: wait 2 days",
			403},
		{"lower-case name", "x-nuget-warning", "w", "w", 403},
		{"no notice", "", "w", "", 403},
		{"line feed in value", "X-NuGet-Warning", "a\nSet-Cookie: x", "", 403},
		{"non-ASCII value", "X-NuGet-Warning", "caf\u00e9", "", 403},
		{"empty value", "X-NuGet-Warning", "", "", 403},
		{"too long", "X-NuGet-Warning", strings.Repeat("a", maxNotice+1), "", 403},
		{"proxy header", "X-Accel-Redirect", "/internal/secret", "", 500},
		{"another X- header", "X-Sendfile", "w", "", 500},
		{"common header", "X-Content-Type-Options", "sniff", "", 500},
		{"not X-", "Warning", "w", "", 500},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply := ecosystem.Reply{Status: 403, Body: []byte("x"), NoticeHeader: tc.header, Notice: tc.value}
			core := &fakeCore{answer: func(Request) Answer {
				return Answer{Outcome: OutcomeRefuse, Code: "cooldown-active", Message: "m"}
			}}
			h := New(core, Options{Adapters: []ecosystem.Adapter{&fakeAdapter{typ: "go", reply: &reply}}})
			w := do(h, "GET", "/go/main/x")
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d", w.Code, tc.status)
			}
			for _, name := range []string{"X-NuGet-Warning", tc.header} {
				if got := w.Header().Get(name); name != "" && got != tc.want && name != "X-Content-Type-Options" {
					t.Errorf("header %s = %q, want %q", name, got, tc.want)
				}
			}
			checkCommon(t, w)
		})
	}
}
