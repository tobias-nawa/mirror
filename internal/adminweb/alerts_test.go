// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// alertsAccount records the acknowledgments; out and err are its answer.
type alertsAccount struct {
	*fakeAccount
	out  []user.AckOutcome
	err  error
	ids  []string
	note string
}

func (a *alertsAccount) AcknowledgeAlerts(_ context.Context, _ user.Caller, ids []string, note string) (
	[]user.AckOutcome, error) {
	a.ids, a.note = ids, note
	return a.out, a.err
}

// alertsOps answers the list of the active alerts.
type alertsOps struct {
	*fakeOps
	alerts []admin.AlertView
	err    error
}

func (o *alertsOps) ListAlerts(_ context.Context, _ admin.Caller, q admin.Query) (admin.AlertPage, error) {
	if state, _ := q.Text("state", 64, nil); state != "active" {
		return admin.AlertPage{}, errors.New("the dashboard reads the active alerts only")
	}
	return admin.AlertPage{Items: o.alerts}, o.err
}

var raised = time.Date(2026, 12, 18, 9, 14, 0, 0, time.UTC)

var someAlerts = []admin.AlertView{
	{ID: "a1", Kind: "hash-mismatch", Severity: "critical", NeedsAck: true, RaisedAt: raised,
		Subject: admin.AlertSubject{Mirror: "npm-main", Package: "<i>lodash</i>", Version: "4.18.1"}},
	{ID: "a2", Kind: "break-glass-login", Severity: "critical", NeedsAck: true, RaisedAt: raised},
	{ID: "a3", Kind: "feed-update-failed", Severity: "warning", RaisedAt: raised,
		Subject: admin.AlertSubject{Type: "npm", Setting: "feed.max_age"}},
}

func alertsHandler(t *testing.T, acc *alertsAccount, ops *alertsOps) http.Handler {
	t.Helper()
	h, err := Handler(Options{Sessions: fakeSessions{state: ready}, Account: acc, Ops: ops, Text: catalog(t),
		Version: "0.4.0", Viewer: func(context.Context) (user.Viewer, bool) {
			return user.Viewer{Name: "bob", Role: "security-admin"}, true
		}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestDashboardAlerts(t *testing.T) {
	acc, ops := &alertsAccount{fakeAccount: &fakeAccount{}}, &alertsOps{alerts: someAlerts}
	h := alertsHandler(t, acc, ops)
	w := do(h, http.MethodGet, "/", nil)
	expect(t, "the dashboard", w, http.StatusOK, "Alerts <bdi>3</bdi>", `<tr class="danger"><td>! hash-mismatch`,
		"npm-main &lt;i&gt;lodash&lt;/i&gt; 4.18.1", "2026-12-18 09:14 UTC", `href="/alerts/acknowledge?id=a1"`,
		"<td>feed-update-failed</td><td><bdi>feed.max_age</bdi>", "0.4.0")
	if strings.Contains(w.Body.String(), "id=a3") {
		t.Error("an alert of a measured state has Acknowledge")
	}
	ops.alerts = nil
	expect(t, "no alert", do(h, http.MethodGet, "/", nil), http.StatusOK, "Alerts <bdi>0</bdi>")
	ops.err = admin.NewProblem("internal", "mirror hit an internal error")
	w = do(h, http.MethodGet, "/", nil)
	expect(t, "no status", w, http.StatusInternalServerError, "Status unavailable: <bdi>mirror hit an internal",
		"0.4.0")
	if strings.Contains(w.Body.String(), "Alerts <bdi>") {
		t.Error("the dashboard shows alerts it could not read")
	}
	acc.noCaller = true
	expect(t, "no caller", do(h, http.MethodGet, "/", nil), http.StatusUnauthorized, "Status unavailable")
}

func TestAcknowledgeForm(t *testing.T) {
	acc, ops := &alertsAccount{fakeAccount: &fakeAccount{}}, &alertsOps{alerts: someAlerts}
	h := alertsHandler(t, acc, ops)
	w := do(h, http.MethodGet, "/alerts/acknowledge?id=a1", nil)
	expect(t, "the form", w, http.StatusOK, `value="a1" checked`, `value="a2">`, "required, at most 1,000 bytes")
	if strings.Contains(w.Body.String(), `value="a3"`) {
		t.Error("the form lists an alert of a measured state")
	}
	ops.alerts = someAlerts[2:]
	expect(t, "nothing to acknowledge", do(h, http.MethodGet, "/alerts/acknowledge", nil), http.StatusOK,
		"no alert needs an acknowledgment")
	ops.err = admin.NewProblem("forbidden", "needs status.read")
	expect(t, "no status", do(h, http.MethodGet, "/alerts/acknowledge", nil), http.StatusForbidden, "cannot read:")
	expect(t, "no status, a change", do(h, http.MethodPost, "/alerts/acknowledge", url.Values{"id": {"a1"}}),
		http.StatusForbidden, "cannot read:")
	if code := badForm(h, "/alerts/acknowledge"); code != http.StatusBadRequest {
		t.Errorf("a form that cannot be read: %d", code)
	}
}

func TestAcknowledge(t *testing.T) {
	acc, ops := &alertsAccount{fakeAccount: &fakeAccount{}}, &alertsOps{alerts: someAlerts}
	h := alertsHandler(t, acc, ops)
	expect(t, "no alert chosen", do(h, http.MethodPost, "/alerts/acknowledge", url.Values{"note": {"x"}}),
		http.StatusBadRequest, "Choose 1 to 100 alerts", `value="x"`)
	acc.out = []user.AckOutcome{{ID: "a1"}}
	w := do(h, http.MethodPost, "/alerts/acknowledge", url.Values{"id": {"a1"}, "note": {" compared the hashes "}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Errorf("acknowledge: %d %v", w.Code, w.Header())
	}
	if len(acc.ids) != 1 || acc.ids[0] != "a1" || acc.note != "compared the hashes" {
		t.Errorf("acknowledged %q with %q", acc.ids, acc.note)
	}
	acc.out = []user.AckOutcome{{ID: "a1"}, {ID: "a2", Refused: "own-action"}, {ID: "a3", Refused: "measured"},
		{ID: "a9", Refused: "not-found"}, {ID: "a1", Refused: "ended"}, {ID: "a2", Refused: "refused"},
		{ID: "a2", Refused: "unknown"}}
	w = do(h, http.MethodPost, "/alerts/acknowledge", url.Values{"id": {"a1", "a2", "a3", "a9"}, "note": {"n"}})
	expect(t, "refused alerts", w, http.StatusConflict,
		"! <bdi>break-glass-login</bdi>: you caused this event",
		"! <bdi>a3</bdi> ends when its condition ends",
		"! <bdi>a9</bdi>: no such alert",
		"! <bdi>hash-mismatch</bdi>: the alert ended already",
		"! <bdi>break-glass-login</bdi>: not acknowledged")
	acc.err = admin.NewProblem("invalid-request", "the note of an acknowledgment is required")
	expect(t, "no note", do(h, http.MethodPost, "/alerts/acknowledge", url.Values{"id": {"a1"}}),
		http.StatusBadRequest, "Write a note of what you checked")
	acc.err = admin.NewProblem("forbidden", "only a security admin or an admin acknowledges an alert")
	expect(t, "refused", do(h, http.MethodPost, "/alerts/acknowledge", url.Values{"id": {"a1"}, "note": {"n"}}),
		http.StatusForbidden, "not acknowledged: <bdi>only a security admin")
	acc.noCaller = true
	expect(t, "no caller", do(h, http.MethodPost, "/alerts/acknowledge", url.Values{"id": {"a1"}}),
		http.StatusUnauthorized, "cannot read:")
}
