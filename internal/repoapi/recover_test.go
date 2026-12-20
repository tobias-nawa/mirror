// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"bytes"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

const panicSecret = "mirror_pull_1_panicsecret"

// panicReader panics on the first read, after the status line went out.
type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("read " + panicSecret) }

func newLogged(answer func(Request) Answer) (http.Handler, *bytes.Buffer) {
	var buf bytes.Buffer
	core := &fakeCore{answer: answer}
	h := New(core, Options{
		Adapters: []ecosystem.Adapter{&fakeAdapter{typ: "go"}},
		Logger:   slog.New(slog.NewTextHandler(&buf, nil)),
	})
	return h, &buf
}

func checkLog(t *testing.T, logged string) {
	t.Helper()
	if !strings.Contains(logged, "a request panicked") || !strings.Contains(logged, "goroutine") {
		t.Fatalf("log has no message or stack: %q", logged)
	}
	if strings.Contains(logged, "panicsecret") {
		t.Fatalf("panic value in the log: %q", logged)
	}
}

func TestCorePanicBeforeHeader(t *testing.T) {
	h, buf := newLogged(func(Request) Answer { panic(panicSecret) })
	w := do(h, "GET", "/go/main/x")
	if w.Code != 500 || w.Body.String() != msgInternal {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
	checkCommon(t, w)
	checkLog(t, buf.String())
}

func TestPanicAfterHeaderAborts(t *testing.T) {
	h, buf := newLogged(func(Request) Answer {
		return Answer{Outcome: OutcomeServe, Body: io.NopCloser(panicReader{}), Length: -1}
	})
	defer func() {
		if r := recover(); r != http.ErrAbortHandler {
			t.Fatalf("recovered %v, want http.ErrAbortHandler", r)
		}
		checkLog(t, buf.String())
	}()
	do(h, "GET", "/go/main/x")
}

func TestAbortIsNotLogged(t *testing.T) {
	h, buf := newLogged(func(Request) Answer {
		return Answer{Outcome: OutcomeServe, Body: io.NopCloser(strings.NewReader("ab")), Length: 5}
	})
	defer func() {
		if r := recover(); r != http.ErrAbortHandler {
			t.Fatalf("recovered %v, want http.ErrAbortHandler", r)
		}
		if buf.Len() != 0 {
			t.Fatalf("logged %q", buf.String())
		}
	}()
	do(h, "GET", "/go/main/x")
}

// Through a real server: the client gets 500, and the error log of net/http stays empty.
func TestCorePanicServer(t *testing.T) {
	h, buf := newLogged(func(Request) Answer { panic(panicSecret) })
	var serverLog bytes.Buffer
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(&serverLog, "", 0)
	srv.Start()
	resp, err := srv.Client().Get(srv.URL + "/go/main/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	srv.Close()
	if resp.StatusCode != 500 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if serverLog.Len() != 0 {
		t.Fatalf("server log %q", serverLog.String())
	}
	checkLog(t, buf.String())
}

func TestTrackWriterUnwrap(t *testing.T) {
	rec := httptest.NewRecorder()
	tw := &trackWriter{ResponseWriter: rec}
	if tw.Unwrap() != rec {
		t.Fatal("Unwrap does not return the inner writer")
	}
	if err := http.NewResponseController(tw).Flush(); err != nil || !rec.Flushed {
		t.Fatalf("flush through the controller: %v", err)
	}
}

func TestDefaultLogger(t *testing.T) {
	h := New(&fakeCore{}, Options{})
	if h.(*handler).log != slog.Default() {
		t.Fatal("no default logger")
	}
}
