// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apihttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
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
