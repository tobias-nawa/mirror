// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/archive"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

func TestFillFailure(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name string
		ctx  context.Context
		err  error
		code string
	}{
		{"blob limit", context.Background(), fmt.Errorf("fill: %w", blob.ErrTooLarge), ecosystem.CodeSizeLimit},
		{"upstream limit", context.Background(), &upstream.TooLargeError{Limit: 1}, ecosystem.CodeSizeLimit},
		{"canceled", done, errors.New("read: connection reset"), ecosystem.CodeUpstreamUnavailable},
		{"other", context.Background(), errors.New("read: connection reset"), ecosystem.CodeUpstreamUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := r.fillFailure(tt.ctx, tt.err); got.fail == nil || got.fail.code != tt.code {
				t.Errorf("fillFailure = %+v, want %s", got.fail, tt.code)
			}
		})
	}
}

func TestArchiveFailure(t *testing.T) {
	if got := archiveFailure(fmt.Errorf("zip: %w", &archive.LimitError{Limit: "entries"})); got.fail.code !=
		ecosystem.CodeSizeLimit || got.fail.msg != "the archive is over a limit of mirror: entries" {
		t.Errorf("limit: %+v", got.fail)
	}
	if got := archiveFailure(errors.New("not a zip file")); got.fail.code != codeDownloadInvalid {
		t.Errorf("not an archive: %+v", got.fail)
	}
}

func TestFirstDownloadAlg(t *testing.T) {
	f := firstDownloadAlg["go"]
	for path, want := range map[string]string{"m/@v/v1.0.0.zip": algH1, "m/@v/v1.0.0.mod": algH1Mod,
		"m/@v/v1.0.0.info": ""} {
		if got := f(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

func TestHashers(t *testing.T) {
	if _, err := newHashers([]string{algSHA256, "md5"}); err == nil {
		t.Error("an unknown algorithm gives hashers")
	}
	hs, err := newHashers([]string{algSHA256, algSHA1, algH1Mod, algH1})
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("module example.com/m\n")
	d, err := blob.DigestFromBytes(func() []byte { s := sha256.Sum256(content); return s[:] }())
	if err != nil {
		t.Fatal(err)
	}
	_, err = hs.values(context.Background(), bytes.NewReader(content), int64(len(content)), d,
		goFile{module: "example.com/m", version: "v1.0.0"}, archive.Limits{})
	if err == nil {
		t.Error("an h1 hash of bytes that are no zip")
	}
}

func TestRefuseError(t *testing.T) {
	req := ecosystem.Request{}
	if got := refuseError(req, &upstream.TooLargeError{Limit: 1}, ""); got.Code != ecosystem.CodeSizeLimit {
		t.Errorf("too large: %s", got.Code)
	}
	if got := refuseError(req, errors.New("bad path"), ecosystem.CodeNotFound); got.Code != ecosystem.CodeNotFound {
		t.Errorf("fallback: %s", got.Code)
	}
	if got := refuseError(req, errors.New("dial"), ""); got.Code != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("other: %s", got.Code)
	}
}

// logBuffer collects the log lines of a core. A download runs detached from its request, so writes can overlap.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestHashMismatchLogsAtError checks the level of the alert hash-mismatch: it is critical, and a critical alert
// logs at error (docs/concepts/12-alerts-and-metrics.md, Severities).
func TestHashMismatchLogsAtError(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	logs := &logBuffer{}
	e.core.logger = slog.New(slog.NewTextHandler(logs, nil))
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "first"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "second"}}})
	status, body = e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeHashMismatch)
	var found bool
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "alert="+codeHashMismatch) {
			found = true
			if !strings.Contains(line, "level=ERROR") {
				t.Errorf("alert line %q, want level ERROR", line)
			}
		}
	}
	if !found {
		t.Errorf("no alert line in %q", logs.String())
	}
}

func TestEntriesOnABrokenDatabase(t *testing.T) {
	x := newEntriesTest(t)
	ctx := addrCtx("192.0.2.1")
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.create(DenyList, EntryRequest{Type: "npm", Package: "a", Reason: "r"}); codeOf(err) !=
		ProblemInternal {
		t.Errorf("create: %v", err)
	}
	if _, err := x.api.ListEntries(ctx, x.read, DenyList, query(t, "", EntryListParams)); codeOf(err) !=
		ProblemInternal {
		t.Errorf("list: %v", err)
	}
	if _, err := x.api.GetEntry(ctx, x.read, DenyList, "1"); codeOf(err) != ProblemInternal {
		t.Errorf("get: %v", err)
	}
}

// withAlerts gives the core of e an alert state on its database and audit log, as cmd/mirror does.
func withAlerts(t *testing.T, e *env) *alerts.Alerts {
	t.Helper()
	al, err := alerts.New(alerts.Options{Store: e.st, Audit: e.core.log, Node: "node-1",
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	e.core.alerts = al
	return al
}

// activeOf returns the active alerts of al by kind.
func activeOf(t *testing.T, al *alerts.Alerts) map[string][]alerts.View {
	t.Helper()
	all, _, err := al.Active(context.Background(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]alerts.View{}
	for _, v := range all {
		out[v.Kind] = append(out[v.Kind], v)
	}
	return out
}

// TestRequestAlertsAreStored checks the alerts that a package request raises: hash-mismatch linked to its
// package.block entry and folded on the next try, blob-damaged, and publish-time-changed. The core writes no alert
// line of its own then.
func TestRequestAlertsAreStored(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	al := withAlerts(t, e)
	logs := &logBuffer{}
	e.core.logger = slog.New(slog.NewTextHandler(logs, nil))
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "first"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "second"}}})
	for range 2 {
		status, body = e.get("file/demo@1.0/a.tar.gz", goodToken)
		wantStatus(t, status, body, http.StatusForbidden, codeHashMismatch)
	}
	hm := activeOf(t, al)[codeHashMismatch]
	if len(hm) != 1 || hm[0].Count != 2 || hm[0].EntryNode != "node-1" || hm[0].Subject.Mirror != "main" ||
		hm[0].Subject.Package != "demo" || hm[0].Subject.Version != "1.0" || !hm[0].NeedsAck {
		t.Errorf("hash-mismatch alerts %+v", hm)
	}
	if strings.Contains(logs.String(), "alert=") {
		t.Errorf("the core logged an alert of its own: %s", logs.String())
	}
	checkDamagedAndLate(t, e, al)
}

// checkDamagedAndLate damages a stored file and changes a publish time, and checks their alerts.
func checkDamagedAndLate(t *testing.T, e *env, al *alerts.Alerts) {
	t.Helper()
	e.publish("other", ver{v: "2.0", published: old, files: []upFile{{name: "b.tar.gz", content: "abc"}}})
	status, body := e.get("file/other@2.0/b.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	for _, p := range blobPaths(t, e.blobDir) {
		if err := os.WriteFile(p, []byte("xyz"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	status, body = e.get("file/other@2.0/b.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if bd := activeOf(t, al)[codeBlobDamaged]; len(bd) == 0 || bd[0].Scope != alerts.NodeScope {
		t.Errorf("blob-damaged alerts %+v", bd)
	}

	e.publish("late", ver{v: "1.0", published: young, files: []upFile{{name: "c.tar.gz", content: "c"}}})
	status, body = e.get("file/late@1.0/c.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "cooldown-active")
	e.publish("late", ver{v: "1.0", published: old, files: []upFile{{name: "c.tar.gz", content: "c"}}})
	status, body = e.get("file/late@1.0/c.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "cooldown-active")
	if pt := activeOf(t, al)["publish-time-changed"]; len(pt) != 1 || pt[0].Subject.Package != "late" ||
		pt[0].EntrySeq == 0 {
		t.Errorf("publish-time-changed alerts %+v", pt)
	}
}

// TestBreakGlassLoginIsStored checks that each break-glass login, failed or not, is an alert of its own on its
// port, raised with the login entry.
func TestBreakGlassLoginIsStored(t *testing.T) {
	st, _, _ := openStores(t)
	log, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	al, err := alerts.New(alerts.Options{Store: st, Audit: log, Node: "node-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	m, err := auth.NewManager(st, auth.DefaultSettings(), AuthAuditWithAlerts(log, al))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := m.CreateBreakGlass(context.Background(), operator("root"))
	if err != nil {
		t.Fatal(err)
	}
	api, err := NewAPI(APIOptions{Store: st, Accounts: m, Audit: log, Settings: config.Defaults(), NodeID: "node-1",
		Alerts: al})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"secret": {secret.Reveal()}}
	for _, port := range []auth.Port{auth.UserPort, auth.AdminPort} {
		w, err := NewWeb(m, WebOptions{Port: port, API: api})
		if err != nil {
			t.Fatal(err)
		}
		serve(w.Login(), webRequest(http.MethodPost, LoginPath, "192.0.2.1", form))
	}
	ports := map[string]int64{}
	for _, v := range activeOf(t, al)[codeBreakGlassLogin] {
		ports[v.Subject.Port] = v.EntrySeq
	}
	// The try on the user port names no account in its entry, so its alert links none.
	if len(ports) != 2 || ports["admin"] == 0 || ports["user"] != 0 {
		t.Errorf("break-glass-login alerts by port: %v", ports)
	}
}

// TestFeedAlertsAreStored checks the feed alerts: a failed update raises feed-update-failed and the next update
// clears it; skipped and unreadable records raise their alerts.
func TestFeedAlertsAreStored(t *testing.T) {
	st, _, _ := openStores(t)
	ctx := context.Background()
	log, err := audit.New(ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	al, err := alerts.New(alerts.Options{Store: st, Audit: log, Node: "node-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	a := FeedAuditWithAlerts(log, func() time.Time { return testNow }, al)
	update := func(r feed.Result) {
		t.Helper()
		if err := st.WriteAgreed(ctx, func(ag *store.Agreed) error { return a.Updated(ctx, ag, r) }); err != nil {
			t.Fatal(err)
		}
	}
	update(feed.Result{Type: "npm", Ecosystem: "npm", Start: testNow, Err: errors.New("status 500")})
	if got := activeOf(t, al); len(got["feed-update-failed"]) != 1 || got["feed-update-failed"][0].EntrySeq == 0 {
		t.Fatalf("after a failed update: %+v", got)
	}
	update(feed.Result{Type: "npm", Ecosystem: "npm", Start: testNow, Skipped: 1, Unreadable: []string{"MAL-1"}})
	got := activeOf(t, al)
	if len(got["feed-update-failed"]) != 0 || len(got["feed-record-skipped"]) != 1 ||
		len(got["feed-record-unreadable"]) != 1 {
		t.Errorf("after an update with skipped and unreadable records: %+v", got)
	}
	// No unreadable record is stored in this database, so the next update clears the alert.
	update(feed.Result{Type: "npm", Ecosystem: "npm", Start: testNow})
	if got := activeOf(t, al); len(got["feed-record-unreadable"]) != 0 || len(got["feed-record-skipped"]) != 1 {
		t.Errorf("after a clean update: %+v", got)
	}
}
