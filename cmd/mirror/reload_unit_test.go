// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/service"
)

func TestLogSwitch(t *testing.T) {
	t.Parallel()
	var a, b bytes.Buffer
	sw := newLogSwitch(slog.NewTextHandler(&a, nil))
	log := slog.New(sw).With("node", "n1").WithGroup("g")
	log.Info("one", "k", 1)
	sw.set(slog.NewJSONHandler(&b, &slog.HandlerOptions{Level: slog.LevelDebug}))
	log.Debug("two", "k", 2)
	if !strings.Contains(a.String(), "node=n1 g.k=1") || !strings.Contains(b.String(), `"node":"n1","g":{"k":2}`) {
		t.Errorf("before the switch %q, after %q", a.String(), b.String())
	}
	if !log.Enabled(context.Background(), slog.LevelDebug) {
		t.Error("the level of the new handler is not in force")
	}
}

func TestSwapHandler(t *testing.T) {
	t.Parallel()
	h := newSwapHandler(http.NotFoundHandler())
	h.set(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	var rec recorder
	h.ServeHTTP(&rec, nil)
	if rec.code != http.StatusTeapot {
		t.Errorf("status = %d", rec.code)
	}
}

// recorder is the smallest ResponseWriter.
type recorder struct {
	code int
	h    http.Header
}

func (r *recorder) Header() http.Header {
	if r.h == nil {
		r.h = http.Header{}
	}
	return r.h
}
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) WriteHeader(code int)        { r.code = code }

func TestReloadHelpers(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	n := &node{log: slog.New(slog.NewTextHandler(&logs, nil))}
	if e := n.unrecorded(fmt.Errorf("write: %w", audit.ErrSecret)); e.Code != hostcall.CodeInvalid ||
		!strings.Contains(e.Message, "form of a token") {
		t.Errorf("a token = %+v", e)
	}
	if e := n.unrecorded(errors.New("disk full")); e.Code != hostcall.CodeInternal ||
		strings.Contains(e.Message+logs.String(), "disk full") || !strings.Contains(logs.String(), "audit log") {
		t.Errorf("a failure = %+v, log %q", e, logs.String())
	}
	if got := n.otherFile("", "/a.toml"); got != "mirror on the local socket runs with the built-in defaults, not "+
		"/a.toml. Nothing changed." {
		t.Errorf("otherFile = %q", got)
	}
	missing := filepath.Join(t.TempDir(), "none.toml")
	if resolvedPath(missing) != missing || resolvedPath("") != "" {
		t.Error("resolvedPath changed a path it cannot resolve")
	}
	var b strings.Builder
	b.WriteString("version = 1\n[mirrors.m]\ntype = \"npm\"\nupstream = \"https://registry.example/\"\n")
	for i := range maxWarnings + 5 {
		fmt.Fprintf(&b, "[[exemptions]]\nmirror = \"m\"\npackage = \"p%d\"\nversion = \"1.0.0\"\nowner = \"o\"\n"+
			"reason = \"x\"\nexpires = \"2020-01-01T00:00:00Z\"\n", i)
	}
	s, err := config.Load("mirror.toml", []byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if got := warningTexts(s); len(got) != maxWarnings+1 || !strings.Contains(got[maxWarnings], "in the log") {
		t.Errorf("%d warnings, last %q", len(got), got[len(got)-1])
	}
}

func TestReloadAnswer(t *testing.T) {
	t.Parallel()
	head, _ := json.Marshal(hostcall.ConfigReloadHead{File: "/m.toml", Keys: 1})
	change, _ := json.Marshal(hostcall.ConfigChange{Key: "log.level"})
	var a reloadAnswer
	if a.item(head) != nil || a.item(change) != nil || a.item(change) == nil {
		t.Error("an answer with more keys than counted was accepted")
	}
	var b reloadAnswer
	if b.item(head) != nil || b.item(json.RawMessage(`{"key":1}`)) == nil {
		t.Error("a change of the wrong form was accepted")
	}
	// An answer that ends early is no answer.
	var out, errOut bytes.Buffer
	if code := printReload(&out, &errOut, hostcall.ConfigReloadArgs{}, reloadAnswer{}, nil); code != exitFail ||
		!strings.Contains(errOut.String(), "no complete answer") {
		t.Errorf("an empty answer = %d, %q", code, errOut.String())
	}
}

func TestWaitDraining(t *testing.T) {
	t.Parallel()
	n := &node{draining: []chan struct{}{make(chan struct{})}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := n.waitDraining(ctx); err == nil {
		t.Error("waitDraining did not end with the context")
	}
	close(n.draining[0])
	if err := n.waitDraining(ctx); err != nil {
		t.Errorf("a finished port: %v", err)
	}
}

// idleDoer counts the calls of CloseIdleConnections.
type idleDoer struct{ closed int }

func (d *idleDoer) Do(*http.Request) (*http.Response, error) { return nil, io.EOF }
func (d *idleDoer) CloseIdleConnections()                    { d.closed++ }

func TestCloseIdle(t *testing.T) {
	t.Parallel()
	kept, replaced := &idleDoer{}, &idleDoer{}
	n := &node{doers: map[string]service.Doer{"a": kept, "b": replaced}}
	n.closeIdle(map[string]service.Doer{"a": kept, "b": &idleDoer{}})
	if kept.closed != 0 || replaced.closed != 1 || n.doers["b"] == replaced {
		t.Errorf("kept %d, replaced %d", kept.closed, replaced.closed)
	}
}

func TestConfigReloadFeed(t *testing.T) {
	t.Parallel()
	export := newFakeExport(t)
	close(export.release)
	root := t.TempDir()
	path := testConfig(t, root, "")
	r := startServe(t, path, newFakeRegistry(t), func(o *startOptions) {
		o.feed, o.feedClient, o.feedURL = nil, export.doer(), "https://osv.example"
	})
	testConfig(t, root, "\n[feed]\nmax_age = \"48h\"\nmax_archive_size = \"2GiB\"\n")
	res, cerr := r.n.ReloadConfig(context.Background(), testCaller, hostcall.ConfigReloadArgs{File: resolvedPath(path)},
		false)
	if cerr != nil || len(res.Changes) != 2 || r.n.settings().Feed.MaxAge != 48*time.Hour {
		t.Fatalf("reload = %+v, %+v", res, cerr)
	}
	// Without a client of the test, a new feed.max_archive_size gets a new client. The test does not commit it: it
	// would reach the real export.
	r.n.opts.feedClient = nil
	cur := r.n.settings()
	next := *cur
	next.Feed.MaxArchiveSize = 3 << 30
	if commit, err := r.n.prepareFeed(context.Background(), cur, &next); err != nil || commit == nil {
		t.Errorf("prepareFeed = %v", err)
	}
}

// TestPrepareReloadRefuses checks that each part of a reload refuses settings that it cannot put in force, and that
// nothing changes. The config file cannot hold most of these values: the checks of the parts stay as a second line.
func TestPrepareReloadRefuses(t *testing.T) {
	t.Parallel()
	export := newFakeExport(t)
	close(export.release)
	r := startServe(t, testConfig(t, t.TempDir(), ""), newFakeRegistry(t), func(o *startOptions) {
		o.feed, o.feedClient, o.feedURL = nil, export.doer(), "https://osv.example"
	})
	before := r.n.settings()
	for name, edit := range map[string]func(s *config.Settings){
		"auth":     func(s *config.Settings) { s.Auth.IdleTimeout = time.Hour },
		"api":      func(s *config.Settings) { s.API.RateLimit = 0 },
		"feed":     func(s *config.Settings) { s.Feed.MaxAge = 0 },
		"tls name": func(s *config.Settings) { s.TLS.Names = []string{"bad name"} },
		"mirror": func(s *config.Settings) {
			s.Mirrors = map[string]*config.Mirror{"other": {Type: "npm", Upstream: "https://registry.example/"}}
		},
		"tls file": func(s *config.Settings) {
			s.Repository.TLS = config.TLSCertificate
			s.Repository.TLSCertFile = filepath.Join(t.TempDir(), "none.crt")
			s.Repository.TLSKeyFile = filepath.Join(t.TempDir(), "none.key")
		},
	} {
		next := *before
		edit(&next)
		if p, err := r.n.prepareReload(context.Background(), &next); err == nil || p != nil {
			t.Errorf("%s: prepareReload = %v", name, err)
		}
	}
	if r.n.settings() != before {
		t.Error("a refused reload changed the settings")
	}
	r.want(r.url("repository", "/livez"), "", http.StatusOK, "")
}
