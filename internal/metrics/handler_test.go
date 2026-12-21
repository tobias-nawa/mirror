// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package metrics

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// route is the handler of a test with a check that refuses with refusal, when set, and counts its releases, and a
// collect that returns the sample families or err.
type route struct {
	refusal  *Refusal
	err      error
	released int
	log      strings.Builder
}

func (rt *route) handler() http.Handler {
	return Handler(Options{
		Check: func(*http.Request) (func(), *Refusal) {
			if rt.refusal != nil {
				return nil, rt.refusal
			}
			return func() { rt.released++ }, nil
		},
		Collect: func(context.Context) ([]Family, error) {
			if rt.err != nil {
				return nil, rt.err
			}
			return sampleFamilies(), nil
		},
		Logger: slog.New(slog.NewTextHandler(&rt.log, nil)),
	})
}

// send sends one request with the headers of pairs and returns the answer.
func (rt *route) send(method, target string, pairs ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(pairs); i += 2 {
		r.Header.Add(pairs[i], pairs[i+1])
	}
	w := httptest.NewRecorder()
	rt.handler().ServeHTTP(w, r)
	return w
}

func TestHandlerServes(t *testing.T) {
	rt := &route{}
	w := rt.send(http.MethodGet, "/metrics")
	h := w.Header()
	if w.Code != http.StatusOK || h.Get("Content-Type") != ContentType || h.Get("Cache-Control") != "no-store" ||
		h.Get("Vary") != "Accept-Encoding" || h.Get("Content-Encoding") != "" || w.Body.String() != sampleDocument {
		t.Errorf("GET: %d %v\n%s", w.Code, h, w.Body)
	}
	parse(t, w.Body.String())
	if w := rt.send(http.MethodHead, "/metrics"); w.Code != http.StatusOK || w.Body.Len() != 0 ||
		w.Header().Get("Content-Length") != strconv.Itoa(len(sampleDocument)) {
		t.Errorf("HEAD: %d %q", w.Code, w.Body)
	}
	if rt.released != 2 {
		t.Errorf("released %d times, want 2", rt.released)
	}
}

func TestHandlerGzip(t *testing.T) {
	rt := &route{}
	for _, c := range []struct {
		accept string
		gz     bool
	}{
		{"gzip", true}, {"GZIP", true}, {"br, gzip;q=0.5", true}, {"gzip; q=1.0", true}, {"deflate", false},
		{"gzip;q=0", false}, {"gzip;q=0.0", false}, {"gzip;q=x", false}, {"*", true}, {"gzip;level=1", true},
		{"*;q=0", false}, {"gzip;q=0, *", false}, {"*, gzip;q=0", false}, {"gzip;q=0, gzip;q=0.5", true},
		{"deflate, *;q=0.1", true}, {"identity", false},
	} {
		w := rt.send(http.MethodGet, "/metrics", "Accept-Encoding", c.accept)
		if got := w.Header().Get("Content-Encoding") == "gzip"; got != c.gz {
			t.Errorf("%q: gzip %v, want %v", c.accept, got, c.gz)
			continue
		}
		if !c.gz {
			continue
		}
		zr, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(zr)
		if err != nil || string(body) != sampleDocument {
			t.Errorf("%q: %q, %v", c.accept, body, err)
		}
	}
}

func TestHandlerRoutes(t *testing.T) {
	rt := &route{}
	for _, target := range []string{"/", "/metrics/", "/Metrics", "/metrics/x", "/livez"} {
		if w := rt.send(http.MethodGet, target); w.Code != http.StatusNotFound || w.Body.String() != "not found\n" {
			t.Errorf("%s: %d %q", target, w.Code, w.Body)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions, "TRACE"} {
		w := rt.send(m, "/metrics")
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d %v", m, w.Code, w.Header())
		}
	}
	if rt.released != 0 {
		t.Errorf("a refused route reached the check: %d", rt.released)
	}
}

func TestHandlerRefuses(t *testing.T) {
	for _, rf := range []Refusal{
		{Status: http.StatusUnauthorized, Message: "the request has no token"},
		{Status: http.StatusForbidden, Message: "the token has no metrics.read"},
		{Status: http.StatusTooManyRequests, RetryAfter: 300, Message: "too many refused credentials"},
	} {
		rt := &route{refusal: &rf}
		w := rt.send(http.MethodGet, "/metrics")
		h := w.Header()
		auth := rf.Status == http.StatusUnauthorized
		if w.Code != rf.Status || w.Body.String() != rf.Message+"\n" || h.Get("Cache-Control") != "no-store" ||
			(h.Get("WWW-Authenticate") == "Bearer") != auth || (h.Get("Retry-After") != "") != (rf.RetryAfter > 0) ||
			strings.Contains(w.Body.String(), "mirror_") {
			t.Errorf("%d: %d %v %q", rf.Status, w.Code, h, w.Body)
		}
		if rf.RetryAfter > 0 && h.Get("Retry-After") != "300" {
			t.Errorf("Retry-After %q", h.Get("Retry-After"))
		}
	}
}

// TestHandlerUnavailable: a collect or a write that fails answers 503 with a fixed text, and the log names a fixed
// category, never the error or the request.
func TestHandlerUnavailable(t *testing.T) {
	rt := &route{err: errors.New("database /secret/path is locked")}
	w := rt.send(http.MethodGet, "/metrics?token=abc")
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != msgUnavailable ||
		strings.Contains(rt.log.String(), "secret") || strings.Contains(rt.log.String(), "abc") ||
		!strings.Contains(rt.log.String(), "category=metrics") || rt.released != 1 {
		t.Errorf("collect error: %d %q, log %q, released %d", w.Code, w.Body, rt.log.String(), rt.released)
	}
	bad := Handler(Options{
		Check:   func(*http.Request) (func(), *Refusal) { return nil, nil },
		Collect: func(context.Context) ([]Family, error) { return []Family{{Name: "bad", Type: Gauge}}, nil },
	})
	w = httptest.NewRecorder()
	bad.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "bad") {
		t.Errorf("invalid family: %d %q", w.Code, w.Body)
	}
}
