// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/store"
)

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

// TestAlertReadsOfTheAPI checks the status with stored alerts, the check states they set, and listAlerts and
// getAlert: status.read reads them, the filters and the cursor work, and a bad parameter or id is refused.
func TestAlertReadsOfTheAPI(t *testing.T) {
	var al *alerts.Alerts
	x := newAPITest(t, true, func(o *APIOptions) {
		var err error
		al, err = alerts.New(alerts.Options{Store: o.Store, Audit: o.Audit, Node: "node-1",
			Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		o.Alerts = al
	})
	ctx := addrCtx("192.0.2.1")
	for _, ev := range []alerts.Event{{Kind: "feed-update-failed", Subject: alerts.Subject{Type: "npm"}},
		{Kind: "feed-update-failed", Subject: alerts.Subject{Type: "pypi"}},
		{Kind: "hash-mismatch", Subject: alerts.Subject{Mirror: "main", Package: "demo", Version: "1.0"}}} {
		if err := al.Raise(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "mon", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	who, _ := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok))
	checkStatusAlerts(t, x, who)
	checkAlertList(t, x, who)
}

// checkStatusAlerts checks the alerts of the status and the states of the checks they set.
func checkStatusAlerts(t *testing.T, x *apiTest, who APICaller) {
	t.Helper()
	s, err := x.api.Status(addrCtx("192.0.2.1"), who)
	if err != nil || len(s.Alerts) != 3 || s.Alerts[0].Kind != "hash-mismatch" || s.Truncated {
		t.Fatalf("status %+v, %v", s, err)
	}
	states := map[string]Check{}
	for _, c := range s.Checks {
		states[c.Name] = c
	}
	if c := states["feed"]; c.State != "warning" || c.Message != "2 alerts: feed-update-failed" {
		t.Errorf("feed check %+v", c)
	}
	if c := states["integrity"]; c.State != "critical" || c.Message != "1 alert: hash-mismatch" {
		t.Errorf("integrity check %+v", c)
	}
	if states["storage"].State != "off" {
		t.Errorf("storage check %+v", states["storage"])
	}
}

// checkAlertList checks listAlerts and getAlert: pages, filters, refused parameters, and the scope.
func checkAlertList(t *testing.T, x *apiTest, who APICaller) {
	t.Helper()
	ctx := addrCtx("192.0.2.1")
	q := func(raw string) Query { return query(t, raw, AlertListParams) }
	p, err := x.api.ListAlerts(ctx, who, q("kind=feed-update-failed&limit=1&state=active"))
	if err != nil || len(p.Items) != 1 || p.Next == "" {
		t.Fatalf("first page %+v, %v", p, err)
	}
	p2, err := x.api.ListAlerts(ctx, who, q("kind=feed-update-failed&limit=1&state=active&cursor="+p.Next))
	if err != nil || len(p2.Items) != 1 || p2.Next != "" || p2.Items[0].ID == p.Items[0].ID {
		t.Errorf("second page %+v, %v", p2, err)
	}
	if v, err := x.api.GetAlert(ctx, who, p.Items[0].ID); err != nil || v.ID != p.Items[0].ID {
		t.Errorf("get %+v, %v", v, err)
	}
	for _, raw := range []string{"state=gone", "kind=Bad_Kind", "since=yesterday", "until=x", "limit=101",
		"cursor=x", "kind=hash-mismatch&cursor=" + p.Next} {
		if _, err := x.api.ListAlerts(ctx, who, q(raw)); codeOf(err) != ProblemInvalidRequest {
			t.Errorf("%s: %v", raw, err)
		}
	}
	checkAlertRefusals(t, x, who, p.Items[0].ID)
}

// checkAlertRefusals checks the problems of the alert reads: an unknown id, a database read that fails, and a
// token without status.read.
func checkAlertRefusals(t *testing.T, x *apiTest, who APICaller, id string) {
	t.Helper()
	ctx := addrCtx("192.0.2.1")
	q := func(raw string) Query { return query(t, raw, AlertListParams) }
	if _, err := x.api.GetAlert(ctx, who, "000000000000000000000000"); codeOf(err) != ProblemNotFound {
		t.Errorf("unknown id: %v", err)
	}
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := x.api.ListAlerts(ended, who, q("")); codeOf(err) != ProblemInternal {
		t.Errorf("list with an ended context: %v", err)
	}
	if _, err := x.api.GetAlert(ended, who, id); codeOf(err) != ProblemInternal {
		t.Errorf("get with an ended context: %v", err)
	}
	other := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "other",
		Scopes: []auth.Scope{auth.AuditRead}, Port: auth.AdminPort})
	nope, _ := x.api.Authenticate(ctx, bearer(AdminAPIPort, other))
	if _, err := x.api.ListAlerts(ctx, nope, q("")); codeOf(err) != ProblemForbidden {
		t.Errorf("list without status.read: %v", err)
	}
	if _, err := x.api.GetAlert(ctx, nope, id); codeOf(err) != ProblemForbidden {
		t.Errorf("get without status.read: %v", err)
	}
}

// TestAlertReadsWithoutState checks the reads of an API without an alert state: an empty list and no alert.
func TestAlertReadsWithoutState(t *testing.T) {
	x := newAPITest(t, true, nil)
	ctx := addrCtx("192.0.2.1")
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "mon", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	who, _ := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok))
	p, err := x.api.ListAlerts(ctx, who, query(t, "", AlertListParams))
	if err != nil || p.Items == nil || len(p.Items) != 0 {
		t.Errorf("list %+v, %v", p, err)
	}
	if _, err := x.api.GetAlert(ctx, who, "000000000000000000000000"); codeOf(err) != ProblemNotFound {
		t.Errorf("get: %v", err)
	}
}
