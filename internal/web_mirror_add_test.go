// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
)

// TestWebMirrorAdd adds a mirror and changes its upstream on the admin web UI with the real core: the audit log names
// the person of the session, a stale ETag is refused, and a security admin cannot add a mirror.
func TestWebMirrorAdd(t *testing.T) {
	e := newWebEnv(t, true)
	e.settle(t, "alice")
	admin := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	want(t, "the form", get(e.admin, "/mirrors/new?type=npm", admin), http.StatusOK, `name="type" value="npm"`,
		"/npm/&lt;name&gt;/")
	want(t, "an http upstream", post(e.admin, "/mirrors", admin, url.Values{"type": {"npm"}, "name": {"web-npm"},
		"upstream": {"http://registry.npmjs.org/"}}), http.StatusBadRequest, `value="http://registry.npmjs.org/"`)
	w := post(e.admin, "/mirrors", admin, url.Values{"type": {"npm"}, "name": {"web-npm"},
		"upstream": {"https://registry.npmjs.org/"}, "cooldown": {"7"}, "cooldown_unit": {"d"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/mirrors/web-npm" {
		t.Fatalf("add: %d\n%s", w.Code, w.Body)
	}
	want(t, "a taken name", post(e.admin, "/mirrors", admin, url.Values{"type": {"npm"}, "name": {"web-npm"},
		"upstream": {"https://registry.npmjs.org/"}}), http.StatusConflict, "not saved:")
	form := get(e.admin, "/mirrors/web-npm/edit", admin)
	want(t, "the edit form", form, http.StatusOK, `value="https://registry.npmjs.org/"`)
	tag := hidden(t, form.Body.String(), "/mirrors/web-npm/edit")
	want(t, "a stale ETag", post(e.admin, "/mirrors/web-npm/edit", admin, url.Values{"etag": {`"0000"`},
		"upstream": {"https://registry.npmjs.org/b/"}}), http.StatusPreconditionFailed, "not saved:")
	want(t, "no change", post(e.admin, "/mirrors/web-npm/edit", admin, url.Values{"etag": {tag},
		"upstream": {"https://registry.npmjs.org/"}}), http.StatusBadRequest, "the patch has no member")
	if w := post(e.admin, "/mirrors/web-npm/edit", admin, url.Values{"etag": {tag},
		"upstream": {"https://registry.npmjs.org/b/"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("edit: %d\n%s", w.Code, w.Body)
	}
	checkMirrorActors(t, e, "user:"+strconv.FormatInt(e.alice.ID, 10))

	if _, err := e.accounts.CreateUser(context.Background(), operator(), auth.NewUser{Name: "sam",
		Role: auth.SecurityAdmin, Password: webPassword}); err != nil {
		t.Fatal(err)
	}
	e.settle(t, "sam")
	sam := e.login(t, e.admin, "sam", "__Host-mirror_admin")
	want(t, "a security admin", post(e.admin, "/mirrors", sam, url.Values{"type": {"npm"}, "name": {"sam-npm"},
		"upstream": {"https://registry.npmjs.org/"}}), http.StatusForbidden, "only an admin")
}

// checkMirrorActors fails unless the audit log has one mirror.add and one mirror.change entry, both by actor.
func checkMirrorActors(t *testing.T, e *webEnv, actor string) {
	t.Helper()
	rows, err := e.st.AuditEntries(context.Background(), store.AuditFilter{}, store.AuditPage{Oldest: true, Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, r := range rows {
		if r.Kind == "mirror.add" || r.Kind == "mirror.change" {
			seen[r.Kind]++
			if r.Actor != actor || r.Mirror != "web-npm" || r.Port != "admin" {
				t.Errorf("%s by %q on %q at port %q, want %s on web-npm", r.Kind, r.Actor, r.Mirror, r.Port, actor)
			}
		}
	}
	if seen["mirror.add"] != 1 || seen["mirror.change"] != 1 {
		t.Errorf("mirror entries = %v", seen)
	}
}
