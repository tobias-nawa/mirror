// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// fakeAdapter is an adapter that only routes and refuses. The tests of the routes never parse: the core does.
type fakeAdapter struct {
	typ   string
	reply *ecosystem.Reply // when set, Refuse returns it
}

func (a *fakeAdapter) Type() string   { return a.typ }
func (a *fakeAdapter) Rewrites() bool { return true }
func (a *fakeAdapter) Parse(string, string, string) (ecosystem.Request, error) {
	return ecosystem.Request{}, errors.New("fake adapter: Parse is the job of the core")
}

func (a *fakeAdapter) Metadata(context.Context, ecosystem.Fetcher, ecosystem.Request) (ecosystem.Metadata, error) {
	return ecosystem.Metadata{}, errors.New("fake adapter: no metadata")
}

func (a *fakeAdapter) Render(io.Writer, ecosystem.Request, ecosystem.Metadata, map[string]bool, string) error {
	return errors.New("fake adapter: no render")
}

func (a *fakeAdapter) Refuse(req ecosystem.Request, code, message string) ecosystem.Reply {
	if a.reply != nil {
		return *a.reply
	}
	status := http.StatusForbidden
	if code == ecosystem.CodeNotFound {
		status = http.StatusNotFound
	}
	return ecosystem.Reply{Status: status, ContentType: "text/x-fake", Body: []byte(code + ": " + message)}
}

// fakeCore answers every request with answer and records what it was asked.
type fakeCore struct {
	mu     sync.Mutex
	answer func(Request) Answer
	calls  []Request
}

func (c *fakeCore) Serve(_ context.Context, req Request) Answer {
	c.mu.Lock()
	c.calls = append(c.calls, req)
	c.mu.Unlock()
	if c.answer == nil {
		return Answer{Outcome: OutcomeServe, Body: io.NopCloser(strings.NewReader("data")), Length: 4}
	}
	return c.answer(req)
}

func (c *fakeCore) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

func (c *fakeCore) last(t *testing.T) Request {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.calls) == 0 {
		t.Fatal("the core was not called")
	}
	return c.calls[len(c.calls)-1]
}

// newFake returns a handler for the types "go" and "npm" with a core that answers with answer.
func newFake(answer func(Request) Answer) (http.Handler, *fakeCore) {
	core := &fakeCore{answer: answer}
	h := New(core, Options{Adapters: []ecosystem.Adapter{&fakeAdapter{typ: "go"}, &fakeAdapter{typ: "npm"}}})
	return h, core
}

// do sends one request to h and returns the recorded answer. header holds name and value pairs.
func do(h http.Handler, method, target string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// checkCommon fails when an answer lacks a header that every answer of the port has.
func checkCommon(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	h := w.Result().Header
	want := map[string]string{
		"Cache-Control":           "no-store",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'; sandbox",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if h.Get("Content-Type") == "" {
		t.Error("no Content-Type")
	}
}

// errReader fails after its data.
type errReader struct{ data string }

func (e *errReader) Read(p []byte) (int, error) {
	if e.data == "" {
		return 0, errors.New("disk read failed")
	}
	n := copy(p, e.data)
	e.data = e.data[n:]
	return n, nil
}

// closeRecorder records whether Close was called.
type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}
