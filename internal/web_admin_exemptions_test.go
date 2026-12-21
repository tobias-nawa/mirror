// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"testing"
	"time"
)

// hidden returns the value of the hidden field etag of the form whose action is action.
func hidden(t *testing.T, body, action string) string {
	t.Helper()
	m := regexp.MustCompile(regexp.QuoteMeta(`action="`+action+`"`) + `>\s*<input type="hidden" name="etag" value="([^"]+)"`).
		FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no form %s with an ETag:\n%s", action, body)
	}
	return html.UnescapeString(m[1])
}

// ask asks for an exemption of next at version on the user port as the user of cookie.
func (e *webEnv) ask(t *testing.T, cookie, version string) {
	t.Helper()
	w := post(e.user, "/exemptions", cookie, url.Values{"mirror": {"npm-main"}, "package": {"next"},
		"version": {version}, "reason": {"needed for the release"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("ask for %s: %d\n%s", version, w.Code, w.Body)
	}
}

// firstID returns the first id in a link of the form prefix<id>.
func firstID(t *testing.T, body, prefix string) string {
	t.Helper()
	m := regexp.MustCompile(regexp.QuoteMeta(prefix) + `(\d+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no link %s<id>:\n%s", prefix, body)
	}
	return m[1]
}

func TestWebAdminExemptions(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	e.settle(t, "dev")
	e.settle(t, "alice")
	dev := e.login(t, e.user, "dev", "__Host-mirror_user")
	e.ask(t, dev, "16.5.2")
	admin := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	list := get(e.admin, "/exemptions", admin)
	want(t, "the open request", list, http.StatusOK, "Open requests <bdi>1</bdi>", "<bdi>dev</bdi>",
		"cooldown-active", "Decide...", "Add exemption...", "In force <bdi>0</bdi>")
	id := firstID(t, list.Body.String(), `href="/exemptions/requests/`)
	page := get(e.admin, "/exemptions/requests/"+id, admin)
	want(t, "the decision", page, http.StatusOK, "Asked by", `name="expires"`, "Reject")
	tag := hidden(t, page.Body.String(), "/exemptions/requests/"+id+"/approve")
	want(t, "an expiry that is no time", post(e.admin, "/exemptions/requests/"+id+"/approve", admin,
		url.Values{"etag": {tag}, "expires": {"tomorrow"}}), http.StatusBadRequest, "not approved:",
		`value="tomorrow"`)
	expires := time.Now().UTC().Add(2 * time.Hour).Format("2006-01-02 15:04")
	if w := post(e.admin, "/exemptions/requests/"+id+"/approve", admin, url.Values{"etag": {tag},
		"expires": {expires}}); w.Code != http.StatusSeeOther {
		t.Fatalf("approve: %d\n%s", w.Code, w.Body)
	}
	want(t, "a decided request", post(e.admin, "/exemptions/requests/"+id+"/approve", admin,
		url.Values{"etag": {tag}, "expires": {expires}}), http.StatusPreconditionFailed, "not approved:")
	list = get(e.admin, "/exemptions?closed=1", admin)
	want(t, "the exemption", list, http.StatusOK, "In force <bdi>1</bdi>", "left", "web UI",
		"Closed, last 30 days <bdi>1</bdi>", ">approved<", "by <bdi>alice</bdi>")
	m := regexp.MustCompile(`href="/exemptions/in-force/(\d+)/shorten"`).FindStringSubmatch(list.Body.String())
	if m == nil {
		t.Fatalf("the exemption has no Shorten:\n%s", list.Body)
	}
	ex := m[1]
	form := get(e.admin, "/exemptions/in-force/"+ex+"/shorten", admin)
	want(t, "the shorten form", form, http.StatusOK, "New expiry")
	tag = hidden(t, form.Body.String(), "/exemptions/in-force/"+ex+"/shorten")
	later := time.Now().UTC().Add(5 * time.Hour).Format("2006-01-02 15:04")
	want(t, "a later expiry", post(e.admin, "/exemptions/in-force/"+ex+"/shorten", admin, url.Values{"etag": {tag},
		"expires": {later}}), http.StatusBadRequest, "not changed:")
	sooner := time.Now().UTC().Add(time.Hour).Format("2006-01-02 15:04")
	if w := post(e.admin, "/exemptions/in-force/"+ex+"/shorten", admin, url.Values{"etag": {tag},
		"expires": {sooner}}); w.Code != http.StatusSeeOther {
		t.Fatalf("shorten: %d\n%s", w.Code, w.Body)
	}
	confirm := get(e.admin, "/exemptions/in-force/"+ex+"/revoke", admin)
	want(t, "the revocation", confirm, http.StatusOK, "decided without the exemption")
	want(t, "a stale ETag", post(e.admin, "/exemptions/in-force/"+ex+"/revoke", admin, url.Values{"etag": {tag}}),
		http.StatusPreconditionFailed, "not revoked:")
	tag = hidden(t, confirm.Body.String(), "/exemptions/in-force/"+ex+"/revoke")
	if w := post(e.admin, "/exemptions/in-force/"+ex+"/revoke", admin, url.Values{"etag": {tag}}); w.Code !=
		http.StatusSeeOther {
		t.Fatalf("revoke: %d\n%s", w.Code, w.Body)
	}
	want(t, "no exemption", get(e.admin, "/exemptions", admin), http.StatusOK, "In force <bdi>0</bdi>")
	want(t, "a revoked exemption", get(e.admin, "/exemptions/in-force/"+ex+"/revoke", admin), http.StatusNotFound,
		"cannot read:")
	want(t, "no request", get(e.admin, "/exemptions/requests/999", admin), http.StatusNotFound, "cannot read:")
	want(t, "the shorten of no exemption", post(e.admin, "/exemptions/in-force/999/shorten", admin,
		url.Values{"etag": {`"x"`}, "expires": {sooner}}), http.StatusNotFound, "not changed:")
}

func TestWebAdminExemptionReject(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	e.settle(t, "dev")
	e.settle(t, "alice")
	dev := e.login(t, e.user, "dev", "__Host-mirror_user")
	e.ask(t, dev, "16.5.3")
	admin := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	id := firstID(t, get(e.admin, "/exemptions", admin).Body.String(), `href="/exemptions/requests/`)
	page := get(e.admin, "/exemptions/requests/"+id, admin)
	tag := hidden(t, page.Body.String(), "/exemptions/requests/"+id+"/reject")
	want(t, "a reject without a reason", post(e.admin, "/exemptions/requests/"+id+"/reject", admin,
		url.Values{"etag": {tag}}), http.StatusBadRequest, "not rejected:")
	if w := post(e.admin, "/exemptions/requests/"+id+"/reject", admin, url.Values{"etag": {tag},
		"reason": {"wait for the <cooldown>"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("reject: %d\n%s", w.Code, w.Body)
	}
	want(t, "the rejected request", get(e.user, "/exemptions", dev), http.StatusOK, ">rejected<",
		"wait for the &lt;cooldown&gt;")
	want(t, "the decision of a decided request", get(e.admin, "/exemptions/requests/"+id, admin), http.StatusOK,
		"</span>rejected by")
}

func TestWebAdminOwnRequest(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	e.settle(t, "alice")
	own := e.login(t, e.user, "alice", "__Host-mirror_user")
	e.ask(t, own, "16.5.4")
	admin := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	list := get(e.admin, "/exemptions", admin)
	want(t, "the own request", list, http.StatusOK, "own request")
	id := firstID(t, list.Body.String(), `href="/exemptions/requests/`)
	want(t, "the own decision", get(e.admin, "/exemptions/requests/"+id, admin), http.StatusOK,
		"alert own-approval", "Approve")
}

func TestWebAdminGrant(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	e.settle(t, "alice")
	admin := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	want(t, "the form", get(e.admin, "/exemptions/new", admin), http.StatusOK, `value="npm-main"`, "own-approval")
	form := url.Values{"mirror": {"npm-main"}, "package": {"next"}, "version": {"16.5.5"}, "owner": {"dev"},
		"reason": {"release"}, "expires": {"soon"}}
	want(t, "an expiry that is no time", post(e.admin, "/exemptions", admin, form), http.StatusBadRequest,
		"not added:", `value="soon"`)
	form.Set("expires", time.Now().UTC().Add(3*time.Hour).Format("2006-01-02 15:04"))
	if w := post(e.admin, "/exemptions", admin, form); w.Code != http.StatusSeeOther {
		t.Fatalf("grant: %d\n%s", w.Code, w.Body)
	}
	want(t, "the granted exemption", get(e.admin, "/exemptions", admin), http.StatusOK, "In force <bdi>1</bdi>",
		"<bdi>16.5.5</bdi>")
}
