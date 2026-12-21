// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"net/http"
	"net/url"
	"testing"
)

// TestWebAdminAlerts acknowledges a real alert from the dashboard of an admin.
func TestWebAdminAlerts(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	id := e.alertID(t)
	cookie := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	want(t, "the dashboard", get(e.admin, "/", cookie), http.StatusOK, "Alerts <bdi>1</bdi>", "! hash-mismatch",
		`href="/alerts/acknowledge?id=`+id+`"`)
	want(t, "the form", get(e.admin, "/alerts/acknowledge?id="+id, cookie), http.StatusOK,
		`value="`+id+`" checked`)
	want(t, "no note", post(e.admin, "/alerts/acknowledge", cookie, url.Values{"id": {id}}), http.StatusBadRequest,
		"Write a note of what you checked")
	w := post(e.admin, "/alerts/acknowledge", cookie, url.Values{"id": {id}, "note": {"compared the hashes"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("acknowledge: %d\n%s", w.Code, w.Body)
	}
	want(t, "the dashboard after", get(e.admin, "/", cookie), http.StatusOK, "Alerts <bdi>0</bdi>")
	want(t, "an ended alert", post(e.admin, "/alerts/acknowledge", cookie, url.Values{"id": {id},
		"note": {"again"}}), http.StatusConflict, "the alert ended already")
}
