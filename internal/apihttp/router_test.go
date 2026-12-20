// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apihttp

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// frontRoutes are routes with plain handlers, for the tests of the router.
func frontRoutes() []Route {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { WriteJSON(w, http.StatusOK, "ok") })
	return []Route{
		{Method: http.MethodGet, Pattern: "/api/v1/things", Operation: "listThings", Handler: ok},
		{Method: http.MethodPost, Pattern: "/api/v1/things", Operation: "createThing", Handler: ok},
		{Method: http.MethodGet, Pattern: "/api/v1/panic", Operation: "panic",
			Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("token mirror_api_x") })},
		{Method: http.MethodGet, Pattern: "/api/v1/late-panic", Operation: "latePanic",
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				panic("late")
			})},
		{Method: http.MethodGet, Pattern: "/api/v1/abort", Operation: "abort",
			Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })},
	}
}

func serve(h http.Handler, method, target string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// problemOf decodes a problem answer.
func problemOf(t *testing.T, w *httptest.ResponseRecorder) Problem {
	t.Helper()
	var p Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatalf("not a problem: %s", w.Body)
	}
	if w.Header().Get("Content-Type") != "application/problem+json" || p.Status != w.Code {
		t.Errorf("problem %d with %q: %+v", w.Code, w.Header().Get("Content-Type"), p)
	}
	return p
}

func TestRouter(t *testing.T) {
	h := Handler(frontRoutes(), testProblems, slog.New(slog.DiscardHandler))
	for name, c := range map[string]struct {
		method, target string
		headers        []string
		status         int
		code, allow    string
	}{
		"get":             {method: "GET", target: "/api/v1/things", status: 200},
		"post":            {method: "POST", target: "/api/v1/things", status: 200},
		"not found":       {method: "GET", target: "/api/v1/nothing", status: 404, code: "not-found"},
		"double slash":    {method: "GET", target: "/api//v1/things", status: 404, code: "not-found"},
		"dot":             {method: "GET", target: "/api/v1/./things", status: 404, code: "not-found"},
		"dot dot":         {method: "POST", target: "/api/v1/x/../things", status: 404, code: "not-found"},
		"trailing slash":  {method: "GET", target: "/api/v1/things/", status: 404, code: "not-found"},
		"other method":    {method: "DELETE", target: "/api/v1/things", status: 405, code: "method-not-allowed", allow: "GET, POST"},
		"head":            {method: "HEAD", target: "/api/v1/things", status: 405, code: "method-not-allowed", allow: "GET, POST"},
		"unknown method":  {method: "BREW", target: "/api/v1/things", status: 405, code: "method-not-allowed"},
		"cross-site get":  {method: "GET", target: "/api/v1/things", headers: []string{"Sec-Fetch-Site", "cross-site"}, status: 403, code: "cross-origin"},
		"cross-site post": {method: "POST", target: "/api/v1/things", headers: []string{"Sec-Fetch-Site", "cross-site"}, status: 403, code: "cross-origin"},
		"other origin":    {method: "GET", target: "/api/v1/things", headers: []string{"Origin", "https://evil.example"}, status: 403, code: "cross-origin"},
		"same origin":     {method: "POST", target: "/api/v1/things", headers: []string{"Sec-Fetch-Site", "same-origin"}, status: 200},
	} {
		w := serve(h, c.method, c.target, c.headers...)
		if w.Code != c.status || w.Header().Get("Cache-Control") != "no-store" ||
			w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
			continue
		}
		if c.code == "" {
			continue
		}
		if p := problemOf(t, w); p.Code != c.code || strings.Contains(p.Detail, "BREW") {
			t.Errorf("%s: %+v", name, p)
		}
		if got := w.Header().Get("Allow"); got != c.allow && c.allow != "" {
			t.Errorf("%s: Allow %q, want %q", name, got, c.allow)
		}
	}
}

func TestRouterPanics(t *testing.T) {
	var buf bytes.Buffer
	h := Handler(frontRoutes(), testProblems, slog.New(slog.NewTextHandler(&buf, nil)))
	w := serve(h, "GET", "/api/v1/panic")
	if p := problemOf(t, w); p.Code != "internal" {
		t.Errorf("a panic: %+v", p)
	}
	if strings.Contains(buf.String(), "mirror_api_x") || !strings.Contains(buf.String(), "panicked") {
		t.Errorf("the log: %s", buf.String())
	}
	for _, target := range []string{"/api/v1/late-panic", "/api/v1/abort"} {
		func() {
			defer func() {
				if v := recover(); v != http.ErrAbortHandler {
					t.Errorf("%s: recovered %v, want ErrAbortHandler", target, v)
				}
			}()
			serve(h, "GET", target)
		}()
	}
	if Handler(nil, testProblems, nil) == nil {
		t.Error("no handler without a logger")
	}
}

// testProblems is a table of the codes this package writes, as the core answers them.
func testProblems(code, detail string) Problem {
	status := map[string]int{CodeCrossOrigin: 403, CodeNotFound: 404, CodeMethodNotAllowed: 405, CodeInternal: 500}
	return Problem{Type: "https://example.test/p#" + code, Status: status[code], Title: code, Detail: detail,
		Code: code}
}

func TestWriteProblem(t *testing.T) {
	many := make([]FieldError, 150)
	for name, c := range map[string]struct {
		p       Problem
		header  string
		value   string
		errors  int
		existed string
	}{
		"unauthenticated": {p: Problem{Code: CodeUnauthenticated, Status: 401}, header: "WWW-Authenticate",
			value: `Bearer realm="mirror"`},
		"rate-limited": {p: Problem{Code: CodeRateLimited, Status: 429, RetryAfter: 7}, header: "Retry-After",
			value: "7"},
		"retry floor": {p: Problem{Code: CodeRateLimited, Status: 429}, header: "Retry-After", value: "1"},
		"invalid":     {p: Problem{Code: CodeInvalidRequest, Status: 400, Errors: []FieldError{{Pointer: "a"}}}, errors: 1},
		"at most 100": {p: Problem{Code: CodeInvalidRequest, Status: 400, Errors: many}, errors: 100},
		"errors only for invalid": {p: Problem{Code: CodeNotFound, Status: 404, Errors: []FieldError{{Pointer: "a"}},
			Existing: "/x"}},
		"already exists": {p: Problem{Code: CodeAlreadyExists, Status: 409, Existing: "/api/v1/x"}, existed: "/api/v1/x"},
		"job running":    {p: Problem{Code: CodeJobRunning, Status: 409, Existing: "/api/v1/j"}, existed: "/api/v1/j"},
	} {
		w := httptest.NewRecorder()
		WriteProblem(w, c.p)
		p := problemOf(t, w)
		if c.header != "" && w.Header().Get(c.header) != c.value {
			t.Errorf("%s: %s %q", name, c.header, w.Header().Get(c.header))
		}
		if len(p.Errors) != c.errors || p.Existing != c.existed || strings.Contains(w.Body.String(), "RetryAfter") {
			t.Errorf("%s: %s", name, w.Body)
		}
	}
}

func TestWriteBodyFailure(t *testing.T) {
	w := httptest.NewRecorder()
	WriteJSON(w, http.StatusOK, make(chan int))
	if p := problemOf(t, w); p.Code != "internal" || w.Code != 500 {
		t.Errorf("%d %+v", w.Code, p)
	}
	if !json.Valid(w.Body.Bytes()) {
		t.Error("the fixed answer is not JSON")
	}
}

func TestCleanPath(t *testing.T) {
	for in, want := range map[string]string{"": "/", "a": "/a", "/a//b/": "/a/b/", "/a/./b": "/a/b", "/": "/",
		"/a/../b": "/b"} {
		if got := cleanPath(in); got != want {
			t.Errorf("cleanPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSafeMethod(t *testing.T) {
	for in, want := range map[string]string{"GET": "GET", "HEAD": "HEAD", "OPTIONS": "OPTIONS", "X<b>": "this method"} {
		if got := safeMethod(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestTrackWriterUnwrap(t *testing.T) {
	rec := httptest.NewRecorder()
	if (&trackWriter{ResponseWriter: rec}).Unwrap() != rec {
		t.Error("Unwrap")
	}
}
