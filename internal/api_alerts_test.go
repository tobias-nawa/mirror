// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/auth"
)

// alertID raises an alert that needs an acknowledgment, once, and returns its id: the path of getAlert.
func (e *apiEnv) alertID(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	ev := alerts.Event{Kind: "hash-mismatch", Subject: alerts.Subject{Mirror: "npm-main", Type: "npm",
		Package: "lodash", Version: "4.17.21", File: "lodash-4.17.21.tgz"}}
	if err := e.alerts.Raise(ctx, ev); err != nil {
		t.Fatal(err)
	}
	all, _, err := e.alerts.Active(ctx, 10)
	if err != nil || len(all) == 0 {
		t.Fatalf("no active alert: %v", err)
	}
	return all[0].ID
}

// TestTokensNeverSeeTheAcknowledgment acknowledges an alert as a person with a note and reads it with a token
// through every operation that shows alerts: no answer names who acknowledged or holds the note.
func TestTokensNeverSeeTheAcknowledgment(t *testing.T) {
	t.Parallel()
	e := newAPIEnv(t, true)
	id := e.alertID(t)
	by, err := alerts.Person(1, "security-admin", netip.MustParseAddr("192.0.2.7"))
	if err != nil {
		t.Fatal(err)
	}
	const note = "checked the tarball by hand"
	out, err := e.alerts.Acknowledge(context.Background(), by, []string{id}, note)
	if err != nil || out[0].Err != nil {
		t.Fatalf("acknowledge: %v %+v", err, out)
	}
	tok := e.token(t, "reader", auth.StatusRead)
	for _, target := range []string{"/api/v1/alerts/" + id, "/api/v1/alerts", "/api/v1/alerts?state=acknowledged",
		"/api/v1/status"} {
		w := send(e.admin, http.MethodGet, target, tok)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", target, w.Code, w.Body)
		}
		body := w.Body.String()
		if strings.Contains(body, note) || strings.Contains(body, "user:1") || strings.Contains(body, "acknowledged_by") {
			t.Errorf("%s shows the acknowledgment: %s", target, body)
		}
	}
	w := send(e.admin, http.MethodGet, "/api/v1/alerts/"+id, tok)
	var a struct{ State string }
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil || a.State != "acknowledged" {
		t.Errorf("state %q, %v", a.State, err)
	}
}

// TestNoRouteAcknowledges checks that no operation of either API port changes an alert: a token never holds
// alerts.write and a person acknowledges in the admin web UI or on the local socket (decision 0051).
func TestNoRouteAcknowledges(t *testing.T) {
	t.Parallel()
	e := newAPIEnv(t, true)
	id := e.alertID(t)
	for _, r := range e.builtRoutes() {
		if strings.HasPrefix(r.pattern, "/api/v1/alerts") && r.method != http.MethodGet {
			t.Errorf("%s %s changes an alert", r.method, r.pattern)
		}
	}
	tok := e.token(t, "all", machineScopes()...)
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		for _, target := range []string{"/api/v1/alerts/" + id, "/api/v1/alerts/" + id + "/ack"} {
			if w := send(e.admin, m, target, tok); w.Code < 400 {
				t.Errorf("%s %s: %d", m, target, w.Code)
			}
		}
	}
	all, _, err := e.alerts.Active(context.Background(), 10)
	if err != nil || len(all) != 1 {
		t.Errorf("the alert is no longer active: %v %d", err, len(all))
	}
}
