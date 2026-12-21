// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apihttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testCall(log *slog.Logger) Call {
	return Call{Operation: "getThing", Timeout: time.Second, Log: log, Problem: func(err error) Problem {
		if errors.Is(err, context.DeadlineExceeded) {
			return testProblems("unavailable", "late")
		}
		return testProblems(CodeInternal, "d")
	}}
}

// TestServeHeaders: an answer with an ETag gets the header, and a 204 answer has no body and no type.
func TestServeHeaders(t *testing.T) {
	run := func(a Answer) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		Serve(w, httptest.NewRequest("GET", "/", nil), testCall(slog.New(slog.DiscardHandler)),
			func(context.Context) (Answer, error) { return a, nil })
		return w
	}
	if w := run(Answer{Status: 200, Body: map[string]int{"a": 1}, ETag: `"abc"`}); w.Header().Get("ETag") != `"abc"` {
		t.Errorf("etag: %v", w.Header())
	}
	w := run(Answer{Status: 204, Body: map[string]int{"a": 1}})
	if got := fmt.Sprintf("%d %q %q", w.Code, w.Body, w.Header().Get("Content-Type")); got != `204 "" ""` {
		t.Errorf("no content: %s", got)
	}
}

func TestServe(t *testing.T) {
	var buf bytes.Buffer
	c := testCall(slog.New(slog.NewTextHandler(&buf, nil)))
	run := func(fn func(context.Context) (Answer, error)) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		Serve(w, httptest.NewRequest("GET", "/api/v1/thing?secret=1", nil), c, fn)
		return w
	}
	w := run(func(context.Context) (Answer, error) {
		return Answer{Status: 201, Body: map[string]int{"a": 1}, Location: "/api/v1/things/1"}, nil
	})
	if w.Code != 201 || strings.TrimSpace(w.Body.String()) != `{"a":1}` || w.Header().Get("Content-Type") != "application/json" ||
		w.Header().Get("Location") != "/api/v1/things/1" {
		t.Errorf("json: %d %s %v", w.Code, w.Body, w.Header())
	}
	w = run(func(context.Context) (Answer, error) {
		return Answer{Status: 200, Raw: []byte("pem"), ContentType: "application/pem-certificate-chain"}, nil
	})
	if w.Body.String() != "pem" || w.Header().Get("Content-Type") != "application/pem-certificate-chain" {
		t.Errorf("raw: %q", w.Body)
	}
	w = run(func(ctx context.Context) (Answer, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("no time limit")
		}
		return Answer{}, errors.New("db")
	})
	if p := problemOf(t, w); p.Code != CodeInternal {
		t.Errorf("failure: %+v", p)
	}
	if !strings.Contains(buf.String(), "operation=getThing") || strings.Contains(buf.String(), "secret") {
		t.Errorf("the log: %s", buf.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w = httptest.NewRecorder()
	Serve(w, httptest.NewRequestWithContext(ctx, "GET", "/", nil), c, func(context.Context) (Answer, error) {
		return Answer{}, context.Canceled
	})
	if w.Body.Len() != 0 {
		t.Errorf("an answer to a client that went away: %s", w.Body)
	}
}

func TestTimeText(t *testing.T) {
	at := time.Date(2026, 12, 18, 14, 5, 0, 0, time.FixedZone("x", 3600))
	if TimeText(at) != "2026-12-18T13:05:00Z" || TimeText(time.Time{}) != "" {
		t.Errorf("TimeText %q", TimeText(at))
	}
}

// TestServeStream: a stream sends its headers with the first write; an error before it is a problem, an error after
// it aborts the connection, and an empty stream still answers.
func TestServeStream(t *testing.T) {
	var logBuf bytes.Buffer
	c := testCall(slog.New(slog.NewTextHandler(&logBuf, nil)))
	run := func(fn func(io.Writer) error) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		Serve(w, httptest.NewRequest("GET", "/x", nil), c, func(context.Context) (Answer, error) {
			return Answer{Status: 200, ContentType: "application/octet-stream", Stream: fn,
				Disposition: "attachment; filename=a", Length: 3}, nil
		})
		return w
	}
	w := run(func(w io.Writer) error { _, err := w.Write([]byte("abc")); return err })
	if w.Code != 200 || w.Body.String() != "abc" || w.Header().Get("Content-Disposition") != "attachment; filename=a" ||
		w.Header().Get("Content-Length") != "3" || w.Header().Get("Content-Type") != "application/octet-stream" {
		t.Errorf("stream: %d %q %v", w.Code, w.Body, w.Header())
	}
	if w := run(func(io.Writer) error { return nil }); w.Code != 200 || w.Body.Len() != 0 {
		t.Errorf("empty stream: %d %q", w.Code, w.Body)
	}
	if w := run(func(io.Writer) error { return errors.New("disk") }); w.Code != 500 ||
		w.Header().Get("Content-Type") != "application/problem+json" {
		t.Errorf("error first: %d %v", w.Code, w.Header())
	}
	defer func() {
		if r := recover(); r != http.ErrAbortHandler || !strings.Contains(logBuf.String(), "getThing") {
			t.Errorf("error after a write: %v, log %s", r, logBuf.String())
		}
	}()
	run(func(w io.Writer) error {
		_, _ = w.Write([]byte("a"))
		return errors.New("disk")
	})
	t.Error("no abort")
}

// failingWriter is a client that went away: every write fails.
type failingWriter struct{ *httptest.ResponseRecorder }

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// TestStreamEnds: a client that goes away during a streamed answer is logged at Info, a source that fails at Error,
// and both abort the connection; Sandbox sends the header of a sandbox.
func TestStreamEnds(t *testing.T) {
	for name, c := range map[string]struct {
		w     http.ResponseWriter
		fn    func(io.Writer) error
		level string
	}{
		"client gone": {failingWriter{httptest.NewRecorder()}, func(w io.Writer) error {
			_, err := io.Copy(w, strings.NewReader("abc"))
			return err
		}, "level=INFO"},
		"source fails": {httptest.NewRecorder(), func(w io.Writer) error {
			_, _ = w.Write([]byte("a"))
			return errors.New("disk")
		}, "level=ERROR"},
	} {
		var logBuf bytes.Buffer
		call := testCall(slog.New(slog.NewTextHandler(&logBuf, nil)))
		func() {
			defer func() {
				if r := recover(); r != http.ErrAbortHandler {
					t.Errorf("%s: %v", name, r)
				}
			}()
			Serve(c.w, httptest.NewRequest("GET", "/x", nil), call, func(context.Context) (Answer, error) {
				return Answer{Status: 200, ContentType: "application/octet-stream", Stream: c.fn}, nil
			})
		}()
		if !strings.Contains(logBuf.String(), c.level) || strings.Count(logBuf.String(), "\n") != 1 {
			t.Errorf("%s: log %s", name, logBuf.String())
		}
	}
	w := httptest.NewRecorder()
	Serve(w, httptest.NewRequest("GET", "/x", nil), testCall(nil), func(context.Context) (Answer, error) {
		return Answer{Status: 200, ContentType: "application/octet-stream", Sandbox: true,
			Stream: func(w io.Writer) error { _, err := w.Write([]byte("a")); return err }}, nil
	})
	if w.Header().Get("Content-Security-Policy") != "sandbox" {
		t.Errorf("sandbox: %v", w.Header())
	}
}
