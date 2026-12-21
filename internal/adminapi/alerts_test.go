// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

func (f *fakeCore) ListAlerts(context.Context, admin.Caller, admin.Query) (admin.AlertPage, error) {
	return f.alerts, f.readErr
}

func (f *fakeCore) GetAlert(_ context.Context, _ admin.Caller, id string) (admin.AlertView, error) {
	f.args = []string{id}
	return f.alerts.Items[0], f.readErr
}

var alertAt = time.Date(2026, 12, 18, 13, 58, 40, 0, time.UTC)

func sampleAlert() admin.AlertView {
	return admin.AlertView{ID: "a8c41f0e2b77a8c41f0e2b77", Kind: "hash-mismatch", Severity: "critical",
		Scope: "cluster", State: "acknowledged", Node: "mirror-1", NeedsAck: true, Count: 2, RaisedAt: alertAt,
		LastSeenAt: alertAt.Add(time.Minute), EndedAt: alertAt.Add(time.Hour), EntryNode: "mirror-1",
		EntrySeq: 48213, Subject: admin.AlertSubject{Mirror: "npm-main", Type: "npm", Package: "lodash"},
		Message: "m"}
}

// TestAlertRoutes checks the shape of listAlerts and getAlert, and that no route acknowledges an alert.
func TestAlertRoutes(t *testing.T) {
	f := &fakeCore{alerts: admin.AlertPage{Items: []admin.AlertView{sampleAlert(), {ID: "b", Kind: "default-opened",
		Severity: "info", Scope: "node", State: "active", Node: "mirror-1", Count: 1, RaisedAt: alertAt,
		LastSeenAt: alertAt, Message: "n"}}, Next: "c1"}}
	f.status = admin.Status{Alerts: []admin.AlertView{sampleAlert()}}
	h := Handler(Routes(f, Options{}), nil)
	one := `{"id":"a8c41f0e2b77a8c41f0e2b77","kind":"hash-mismatch","severity":"critical","scope":"cluster",` +
		`"state":"acknowledged","node":"mirror-1","needs_ack":true,"count":2,"raised_at":"2026-12-18T13:58:40Z",` +
		`"last_seen_at":"2026-12-18T13:59:40Z","ended_at":"2026-12-18T14:58:40Z",` +
		`"audit_entry":{"node":"mirror-1","seq":48213},` +
		`"subject":{"mirror":"npm-main","type":"npm","package":"lodash"},"message":"m"}`
	w := serve(h, "GET", "/api/v1/alerts?state=active&limit=2")
	want := `{"items":[` + one + `,{"id":"b","kind":"default-opened","severity":"info","scope":"node",` +
		`"state":"active","node":"mirror-1","needs_ack":false,"count":1,"raised_at":"2026-12-18T13:58:40Z",` +
		`"last_seen_at":"2026-12-18T13:58:40Z","subject":{},"message":"n"}],"next_cursor":"c1"}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("list %d\n%s\nwant\n%s", w.Code, w.Body, want)
	}
	if w := serve(h, "GET", "/api/v1/alerts/a8c41f0e2b77a8c41f0e2b77"); w.Code != 200 ||
		strings.TrimSpace(w.Body.String()) != one || f.args[0] != "a8c41f0e2b77a8c41f0e2b77" {
		t.Errorf("get %d %s", w.Code, w.Body)
	}
	if w := serve(h, "GET", "/api/v1/status"); !strings.Contains(w.Body.String(), `"alerts":[`+one+`]`) {
		t.Errorf("status %s", w.Body)
	}
	for _, r := range []struct{ method, target string }{
		{"POST", "/api/v1/alerts/a8c41f0e2b77a8c41f0e2b77/ack"}, {"POST", "/api/v1/alerts/a8c41f0e2b77a8c41f0e2b77"},
		{"PATCH", "/api/v1/alerts/a8c41f0e2b77a8c41f0e2b77"}, {"POST", "/api/v1/alerts"},
	} {
		if w := serve(h, r.method, r.target); w.Code != 404 && w.Code != 405 {
			t.Errorf("%s %s: %d, want no route", r.method, r.target, w.Code)
		}
	}
	f.readErr = admin.NewProblem(admin.ProblemNotFound, "the alert does not exist")
	for _, target := range []string{"/api/v1/alerts", "/api/v1/alerts/x"} {
		if p := decodeProblem(t, serve(h, "GET", target)); p.Code != "not-found" {
			t.Errorf("%s: %+v", target, p)
		}
	}
}
