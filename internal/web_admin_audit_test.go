// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestWebAdminAudit reads the audit log on the real core: the rows, one entry, a refused filter, and a chain check
// through to its report.
func TestWebAdminAudit(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	cookie := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	list := get(e.admin, "/audit-log", cookie)
	want(t, "the audit log", list, http.StatusOK, ">login<", "<bdi>alice</bdi>", "Check chain")
	link := regexp.MustCompile(`href="(/audit-log/node-1/\d+)"`).FindStringSubmatch(list.Body.String())
	if link == nil {
		t.Fatalf("no row links its entry:\n%s", list.Body)
	}
	want(t, "one entry", get(e.admin, link[1], cookie), http.StatusOK, "Node", "sha256 ")
	want(t, "a refused filter", get(e.admin, "/audit-log?kind=no.such.kind", cookie), http.StatusBadRequest,
		"filter: ")
	want(t, "a page past the last", get(e.admin, "/audit-log?mirror=npm-main", cookie), http.StatusOK,
		"0 entries for this filter")

	w := post(e.admin, "/audit-log/verify", cookie, url.Values{"since": {""}, "until": {""}})
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/audit-log/verify/") {
		t.Fatalf("check chain: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
	at := w.Header().Get("Location")
	deadline := time.Now().Add(10 * time.Second)
	for {
		page := get(e.admin, at, cookie)
		body := html.UnescapeString(page.Body.String())
		if page.Code == http.StatusOK && strings.Contains(body, "entries checked") {
			if strings.Contains(body, "hx-get") || !strings.Contains(body, "whole") {
				t.Errorf("a finished check:\n%s", page.Body)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the chain check did not finish:\n%s", page.Body)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
