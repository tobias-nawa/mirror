// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
)

// TestWebMirrorList reads mirrors-list and client-setup through the core on both ports, for each role.
func TestWebMirrorList(t *testing.T) {
	e := newWebEnv(t, true)
	if _, err := e.accounts.CreateUser(context.Background(), operator(), auth.NewUser{Name: "rita",
		Role: auth.Reader, Password: webPassword}); err != nil {
		t.Fatal(err)
	}
	e.settle(t, "dev")
	dev := e.login(t, e.user, "dev", "__Host-mirror_user")
	rita := e.login(t, e.user, "rita", "__Host-mirror_user")
	w := get(e.user, "/mirrors", dev)
	want(t, "the list of a developer", w, http.StatusOK, "Mirrors <bdi>1</bdi>", `href="/mirrors/npm-main"`,
		"no request yet")
	if strings.Contains(w.Body.String(), "registry.npmjs.org") {
		t.Errorf("the user port shows the upstream:\n%s", w.Body)
	}
	want(t, "the list of a reader", get(e.user, "/mirrors", rita), http.StatusOK, "Mirrors <bdi>1</bdi>")
	want(t, "the setup of a developer", get(e.user, "/client-setup", dev), http.StatusOK,
		`value="npm-main" selected`, "/npm/npm-main/", `href="/tokens/new"`, ".npmrc")
	w = get(e.user, "/client-setup", rita)
	want(t, "the setup of a reader", w, http.StatusOK, "pull token, role developer")
	if strings.Contains(w.Body.String(), "/tokens/new") {
		t.Errorf("a reader may create a pull token:\n%s", w.Body)
	}
	want(t, "an unknown mirror", get(e.user, "/client-setup?mirror=gone", dev), http.StatusNotFound, "cannot read:")
	if w := get(e.user, "/mirrors", ""); w.Code != http.StatusSeeOther {
		t.Errorf("the list without a session: %d", w.Code)
	}
	if w := get(e.user, "/ca.crt", ""); w.Code != http.StatusSeeOther {
		t.Errorf("the CA without a session: %d", w.Code)
	}

	e.settle(t, "alice")
	alice := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	want(t, "the list of an admin", get(e.admin, "/mirrors", alice), http.StatusOK, `href="/mirrors/new"`,
		"<bdi>registry.npmjs.org</bdi>")
	w = get(e.admin, "/ca.crt", alice)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Body.String(), "-----BEGIN CERTIFICATE-----") {
		t.Errorf("ca.crt: %d %q", w.Code, w.Body)
	}
}
