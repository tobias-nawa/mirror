// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
)

// addMirror adds a mirror of the database through the admin API and returns its name.
func (e *webEnv) addMirror(t *testing.T) string {
	t.Helper()
	return e.mirrorTarget(t, "/api/v1/mirrors/{mirror}/config")
}

func TestWebMirrorDetail(t *testing.T) {
	e := newWebEnv(t, true)
	if _, err := e.accounts.CreateUser(context.Background(), operator(), auth.NewUser{Name: "sam",
		Role: auth.SecurityAdmin, Password: webPassword}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "sam", "dev"} {
		e.settle(t, name)
	}
	name := e.addMirror(t)
	page := "/mirrors/" + name
	alice := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	want(t, "the mirror for an admin", get(e.admin, page, alice), http.StatusOK, "/npm/"+name+"/",
		"https://registry.npmjs.org/", "no request yet", page+`/policy"`, page+`/edit"`, page+`/remove"`,
		"Deny entries <bdi>0</bdi>")
	sam := e.login(t, e.admin, "sam", "__Host-mirror_admin")
	w := get(e.admin, page, sam)
	want(t, "the mirror for a security admin", w, http.StatusOK, "Deny entries", page+`/policy"`)
	if strings.Contains(w.Body.String(), page+`/edit"`) || strings.Contains(w.Body.String(), page+`/remove"`) {
		t.Errorf("a security admin gets a control that needs mirrors.write:\n%s", w.Body)
	}
	dev := e.login(t, e.user, "dev", "__Host-mirror_user")
	want(t, "the mirror on the user port", get(e.user, page, dev), http.StatusOK, "/npm/"+name+"/", "Cooldown")
	want(t, "no such mirror on the user port", get(e.user, "/mirrors/gone", dev), http.StatusNotFound,
		"no such mirror")

	form := get(e.admin, page+"/policy", alice)
	want(t, "the policy form", form, http.StatusOK, `name="cooldown"`)
	tag := hidden(t, form.Body.String(), page+"/policy")
	change := url.Values{"etag": {`"0000"`}, "cooldown": {"5"}, "unit": {"d"}, "dry_run": {"off"},
		"install_scripts": {"flag"}, "reason": {"a longer cooldown than the default"}}
	want(t, "a stale ETag", post(e.admin, page+"/policy", alice, change), http.StatusPreconditionFailed,
		"not changed:")
	change.Set("etag", tag)
	if w := post(e.admin, page+"/policy", sam, change); w.Code != http.StatusSeeOther {
		t.Fatalf("the policy change by a security admin: %d\n%s", w.Code, w.Body)
	}
	want(t, "the new cooldown", get(e.admin, page, alice), http.StatusOK, "5 d", ">"+name+"<")
	change.Set("etag", hidden(t, get(e.admin, page+"/policy", alice).Body.String(), page+"/policy"))
	change.Set("cooldown", "6")
	if w := post(e.admin, page+"/policy", alice, change); w.Code != http.StatusSeeOther {
		t.Fatalf("the policy change by an admin: %d\n%s", w.Code, w.Body)
	}
	want(t, "the cooldown of the admin", get(e.admin, page, alice), http.StatusOK, "6 d")

	confirm := get(e.admin, page+"/remove", alice)
	tag = hidden(t, confirm.Body.String(), page+"/remove")
	want(t, "another name", post(e.admin, page+"/remove", alice, url.Values{"etag": {tag}, "name": {"npm-main"}}),
		http.StatusBadRequest, "the name does not match")
	if w := post(e.admin, page+"/remove", alice, url.Values{"etag": {tag}, "name": {name}}); w.Code !=
		http.StatusSeeOther || w.Header().Get("Location") != "/mirrors" {
		t.Fatalf("the removal: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
	want(t, "the removed mirror", get(e.admin, page, alice), http.StatusNotFound, "no such mirror")
}
