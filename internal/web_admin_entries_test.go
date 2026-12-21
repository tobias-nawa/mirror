// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"testing"
)

// TestWebAdminEntries adds and removes a deny entry of a mirror on the real core, with a stale ETag in between.
func TestWebAdminEntries(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	e.settle(t, "alice")
	cookie := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	want(t, "no entry", get(e.admin, "/mirrors/npm-main", cookie), http.StatusOK, "Deny entries <bdi>0</bdi>",
		"Allow entries <bdi>0</bdi>")
	want(t, "no such mirror", get(e.admin, "/mirrors/gone", cookie), http.StatusNotFound, "no such mirror")
	w := post(e.admin, "/mirrors/npm-main/deny", cookie, url.Values{"package": {"axios"}, "version": {"1.14.1"},
		"reason": {"malicious dependency <plain-crypto-js>"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/mirrors/npm-main" {
		t.Fatalf("add: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
	list := get(e.admin, "/mirrors/npm-main", cookie)
	want(t, "the entry", list, http.StatusOK, "Deny entries <bdi>1</bdi>", "<bdi>axios</bdi>",
		"malicious dependency &lt;plain-crypto-js&gt;")
	want(t, "the same entry again", post(e.admin, "/mirrors/npm-main/deny", cookie, url.Values{
		"package": {"axios"}, "version": {"1.14.1"}, "reason": {"again"}}), http.StatusConflict, "not added:")
	m := regexp.MustCompile(`href="(/mirrors/npm-main/deny/[^/]+/remove)"`).FindStringSubmatch(list.Body.String())
	if m == nil {
		t.Fatalf("the entry has no Remove:\n%s", list.Body)
	}
	confirm := get(e.admin, m[1], cookie)
	want(t, "the confirmation", confirm, http.StatusOK, "decides nothing from the next request")
	tag := regexp.MustCompile(`name="etag" value="([^"]+)"`).FindStringSubmatch(confirm.Body.String())
	if tag == nil {
		t.Fatalf("the confirmation has no ETag:\n%s", confirm.Body)
	}
	want(t, "a stale ETag", post(e.admin, m[1], cookie, url.Values{"etag": {`"0000"`}}),
		http.StatusPreconditionFailed, "not removed:")
	if w := post(e.admin, m[1], cookie, url.Values{"etag": {html.UnescapeString(tag[1])}}); w.Code !=
		http.StatusSeeOther {
		t.Errorf("remove: %d\n%s", w.Code, w.Body)
	}
	want(t, "after the removal", get(e.admin, "/mirrors/npm-main", cookie), http.StatusOK,
		"Deny entries <bdi>0</bdi>")
	want(t, "a removed entry", get(e.admin, m[1], cookie), http.StatusNotFound, "no such entry")
}
