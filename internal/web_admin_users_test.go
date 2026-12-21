// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
)

// TestWebAdminUsers runs the users pages on a real core: an admin adds a user, changes the role, ends the
// sessions, and creates the break-glass admin; the core refuses the own role and a security admin.
func TestWebAdminUsers(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	e.settle(t, "alice")
	cookie := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	want(t, "the list", get(e.admin, "/users", cookie), http.StatusOK, "Users <bdi>2</bdi>", ">you<", "<bdi>dev</bdi>")
	w := post(e.admin, "/users", cookie, url.Values{"name": {"frank"}, "role": {"reader"},
		"password": {webPassword}, "repeat": {webPassword}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("add: %d\n%s", w.Code, w.Body)
	}
	want(t, "a short password", post(e.admin, "/users", cookie, url.Values{"name": {"gary"}, "role": {"reader"},
		"password": {"short"}, "repeat": {"short"}}), http.StatusBadRequest, "not added:")
	users, err := e.st.Users(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, u := range users {
		ids[u.Name] = strconv.FormatInt(u.ID, 10)
	}
	if w := post(e.admin, "/users/"+ids["frank"]+"/role", cookie, url.Values{"role": {"developer"}}); w.Code !=
		http.StatusSeeOther {
		t.Errorf("role: %d\n%s", w.Code, w.Body)
	}
	want(t, "the new role", get(e.admin, "/users/"+ids["frank"], cookie), http.StatusOK,
		`value="developer" selected`)
	want(t, "the own role", post(e.admin, "/users/"+ids["alice"]+"/role", cookie, url.Values{"role": {"reader"}}),
		http.StatusForbidden, "not saved:")
	if w := post(e.admin, "/users/"+ids["frank"]+"/sessions", cookie, nil); w.Code != http.StatusSeeOther {
		t.Errorf("end sessions: %d\n%s", w.Code, w.Body)
	}
	w = post(e.admin, "/users/break-glass", cookie, nil)
	want(t, "the break-glass secret", w, http.StatusOK, "shown once; keep it offline")
	if m := regexp.MustCompile(`<code class="secret">([^<]{20,})</code>`).FindStringSubmatch(w.Body.String()); m == nil {
		t.Errorf("no secret shown:\n%s", w.Body)
	}
	if strings.Contains(get(e.admin, "/users", cookie).Body.String(), `class="secret"`) {
		t.Error("the list shows a secret")
	}
	if _, err := e.accounts.CreateUser(context.Background(), operator(), auth.NewUser{Name: "sam",
		Role: auth.SecurityAdmin, Password: webPassword}); err != nil {
		t.Fatal(err)
	}
	sam := e.login(t, e.admin, "sam", "__Host-mirror_admin")
	want(t, "a security admin", get(e.admin, "/users", sam), http.StatusForbidden, "cannot read:")
}
