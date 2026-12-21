// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/policy"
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

// TestHashAlertWithoutTheEntry checks a hash-mismatch block whose entry cannot be written, here because the audit
// log refuses an event without a package: the client gets audit-unavailable, the core logs the alert, and a raise
// of its own stores it.
func TestHashAlertWithoutTheEntry(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	al := withAlerts(t, e)
	logs := &logBuffer{}
	e.core.logger = slog.New(slog.NewTextHandler(logs, nil))
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter, now: time.Now()}
	d := policy.Decision{Action: policy.ActionBlock, Code: policy.CodeHashMismatch, Check: 1, Alert: true}
	if got := r.blocked(context.Background(), subject{file: "a.tar.gz"}, d); got.Code != codeAuditUnavailable {
		t.Errorf("block: %s", got.Code)
	}
	if !strings.Contains(logs.String(), "alert="+codeHashMismatch) {
		t.Errorf("log: %s", logs.String())
	}
	if hm := activeOf(t, al)[codeHashMismatch]; len(hm) != 1 || hm[0].EntrySeq != 0 || hm[0].Subject.File !=
		"a.tar.gz" {
		t.Errorf("hash-mismatch alerts %+v", hm)
	}
}

// An adapter whose package lists do not fit in memory raises index-full, folded into one alert of the mirror; without
// an alert state the core logs it.
func TestIndexFullAlert(t *testing.T) {
	e := newEnv(t, "rpm", nil)
	logs := &logBuffer{}
	e.core.logger = slog.New(slog.NewTextHandler(logs, nil))
	status, body := e.get("meta/index-full", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, ecosystem.CodeSizeLimit)
	if !strings.Contains(logs.String(), "alert="+alertIndexFull) {
		t.Errorf("log: %s", logs.String())
	}
	al := withAlerts(t, e)
	for range 2 {
		status, body = e.get("meta/index-full", goodToken)
		wantStatus(t, status, body, http.StatusForbidden, ecosystem.CodeSizeLimit)
	}
	got := activeOf(t, al)[alertIndexFull]
	if len(got) != 1 || got[0].Count != 2 || got[0].Subject.Mirror != "main" || got[0].Subject.Type != "rpm" ||
		!got[0].NeedsAck || got[0].Severity != alerts.Critical {
		t.Errorf("index-full alerts %+v", got)
	}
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
	// With an alert state the damaged file is recorded in quarantine too.
	if q, err := e.st.QuarantinedFile(context.Background(), digestOf("xyz")); err != nil ||
		q.Cause != store.CauseBlobDamaged {
		t.Errorf("the record of the damaged file: %+v, %v", q.QuarantineFile, err)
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

// breakGlassWebs returns the alert state and the login pages of the user and the admin port on a new database.
func breakGlassWebs(t *testing.T) (*store.Store, *auth.Manager, *alerts.Alerts, map[auth.Port]*Web) {
	t.Helper()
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
	api, err := NewAPI(APIOptions{Store: st, Accounts: m, Audit: log, Settings: config.Defaults(), NodeID: "node-1",
		Alerts: al})
	if err != nil {
		t.Fatal(err)
	}
	webs := map[auth.Port]*Web{}
	for _, port := range []auth.Port{auth.UserPort, auth.AdminPort} {
		if webs[port], err = NewWeb(m, WebOptions{Port: port, API: api}); err != nil {
			t.Fatal(err)
		}
	}
	return st, m, al, webs
}

// TestBreakGlassLoginIsStored checks that each break-glass login on the admin port, failed or not, is an alert of
// its own raised with the login entry, and that the tries on another port fold into one alert of the port.
func TestBreakGlassLoginIsStored(t *testing.T) {
	st, m, al, webs := breakGlassWebs(t)
	secret, err := m.CreateBreakGlass(context.Background(), operator("root"))
	if err != nil {
		t.Fatal(err)
	}
	// Tries on the user port, where the break-glass admin does not exist, fold into one alert of the port.
	for i := range 3 {
		addr := "192.0.2." + strconv.Itoa(i+1)
		serve(webs[auth.UserPort].Login(), webRequest(http.MethodPost, LoginPath, addr, url.Values{"secret": {"x"}}))
	}
	serve(webs[auth.AdminPort].Login(), webRequest(http.MethodPost, LoginPath, "192.0.2.9",
		url.Values{"secret": {secret.Reveal()}}))
	ports := map[string][]alerts.View{}
	for _, v := range activeOf(t, al)[codeBreakGlassLogin] {
		ports[v.Subject.Port] = append(ports[v.Subject.Port], v)
	}
	// The tries on the user port name no account in their entries, so their alert links none.
	if len(ports["user"]) != 1 || ports["user"][0].Count != 3 || ports["user"][0].EntrySeq != 0 ||
		len(ports["admin"]) != 1 || ports["admin"][0].EntrySeq == 0 {
		t.Fatalf("break-glass-login alerts by port: %+v", ports)
	}
	checkOwnLogin(t, st, al, ports["admin"][0].ID)
	// A failed try on the admin port names only the client address, which is no cause.
	serve(webs[auth.AdminPort].Login(), webRequest(http.MethodPost, LoginPath, "192.0.2.8", url.Values{"secret": {"x"}}))
	if n := len(activeOf(t, al)[codeBreakGlassLogin]); n != 3 {
		t.Errorf("break-glass-login alerts after a failed try on the admin port: %d", n)
	}
}

// checkOwnLogin checks that the break-glass admin, the cause of the alert id of its login, cannot acknowledge it.
func checkOwnLogin(t *testing.T, st *store.Store, al *alerts.Alerts, id string) {
	t.Helper()
	ctx := context.Background()
	var causes []string
	if err := st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		var err error
		causes, err = w.Alerts().Causes(ctx, id)
		return err
	}); err != nil || len(causes) != 1 {
		t.Fatalf("causes: %v, %v", causes, err)
	}
	user, err := strconv.ParseInt(strings.TrimPrefix(causes[0], "user:"), 10, 64)
	if err != nil {
		t.Fatalf("cause %q: %v", causes[0], err)
	}
	by, err := alerts.Person(user, "admin", netip.MustParseAddr("192.0.2.9"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := al.Acknowledge(ctx, by, []string{id}, "checked")
	if err != nil || len(out) != 1 || !errors.Is(out[0].Err, alerts.ErrOwnAction) {
		t.Errorf("own acknowledgment: %+v, %v", out, err)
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
	// The access check goes back to off at this clear, after the start of the API.
	if err := al.Raise(context.Background(), alerts.Event{Kind: "local-socket-unavailable"}); err != nil {
		t.Fatal(err)
	}
	if err := al.Clear(context.Background(), "local-socket-unavailable", alerts.Subject{}); err != nil {
		t.Fatal(err)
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
	if c := states["storage"]; c.State != "off" || !c.Since.Equal(x.api.started) {
		t.Errorf("storage check %+v", c)
	}
	if c := states["access"]; c.State != "off" || !c.Since.After(x.api.started) {
		t.Errorf("access check %+v, want since the clear after %v", c, x.api.started)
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

// TestAlertReadsFail checks the status and the alert reads when the database of the alert state cannot be read:
// each answers internal.
func TestAlertReadsFail(t *testing.T) {
	other, _, _ := openStores(t)
	log, err := audit.New(context.Background(), other, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	al, err := alerts.New(alerts.Options{Store: other, Audit: log, Node: "node-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	x := newAPITest(t, true, func(o *APIOptions) { o.Alerts = al })
	if x.api.Alerts() != al {
		t.Error("the API has another alert state")
	}
	ctx := addrCtx("192.0.2.1")
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "mon", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	who, _ := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok))
	if _, err := x.api.Status(ctx, who); codeOf(err) != ProblemInternal {
		t.Errorf("status: %v", err)
	}
	if _, err := x.api.ListAlerts(ctx, who, query(t, "", AlertListParams)); codeOf(err) != ProblemInternal {
		t.Errorf("list: %v", err)
	}
}

// TestVoidedReleaseAlert: a malware block of a version whose release a new report ended raises the alert
// malware-release-voided with the block, or logs it without an alert state; a plain malware block raises none.
func TestVoidedReleaseAlert(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	logs := &logBuffer{}
	e.core.logger = slog.New(slog.NewTextHandler(logs, nil))
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter, now: testNow}
	s := subject{pkg: "demo", version: "1.0"}
	voided := policy.Decision{Action: policy.ActionBlock, Code: policy.CodeMalware, Check: 3, Alert: true}
	r.blocked(t.Context(), s, voided)
	if !strings.Contains(logs.String(), "alert=malware-release-voided") {
		t.Errorf("no alert line without an alert state: %s", logs.String())
	}
	al := withAlerts(t, e)
	plain := voided
	plain.Alert = false
	r.blocked(t.Context(), s, plain)
	if len(activeOf(t, al)) != 0 {
		t.Errorf("a plain malware block raised %v", activeOf(t, al))
	}
	r.blocked(t.Context(), s, voided)
	if v := activeOf(t, al)[alertVoided]; len(v) != 1 || v[0].Subject.Package != "demo" || !v[0].NeedsAck {
		t.Errorf("malware-release-voided alerts %+v", v)
	}
}
