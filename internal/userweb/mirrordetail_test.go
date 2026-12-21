// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userweb

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/user"
)

// detailHandler returns the user web UI with the mirror view v, or the error err, for a person with role.
func detailHandler(t *testing.T, role string, v *user.MirrorView, err *error) http.Handler {
	t.Helper()
	m := &fakeMirrors{get: func(name string) (user.MirrorView, error) {
		if name != v.Name {
			return user.MirrorView{}, user.NewProblem(user.ProblemNotFound, "no mirror")
		}
		return *v, *err
	}}
	h, herr := Handler(Options{Sessions: fakeSessions{state: user.LoginState{SetupDone: true, LocalAccounts: true}},
		Account: &fakeAccount{form: user.MirrorForm{RepositoryPort: 6477, OpenRepository: true}}, Mirrors: m, Text: catalog(t),
		Viewer: func(context.Context) (user.Viewer, bool) { return user.Viewer{Name: "carol", Role: role}, true }})
	if herr != nil {
		t.Fatal(herr)
	}
	return h
}

func TestMirrorDetail(t *testing.T) {
	v := &user.MirrorView{Name: "npm-main", Type: "npm", Path: "/npm/npm-main/"}
	v.UpstreamState.State, v.UpstreamState.LastFetchAt = "ok", "2026-12-18T11:58:00Z"
	v.Policy.Cooldown, v.Policy.InstallScripts = "3d", "<flag>"
	var err error
	h := detailHandler(t, "reader", v, &err)
	w := do(h, http.MethodGet, "/mirrors/npm-main", nil)
	expect(t, "a reader", w, http.StatusOK, "Mirrors</a> &gt; npm-main", "repository port <bdi>6477</bdi>",
		`href="/client-setup?mirror=npm-main"`, "last fetch <bdi>2026-12-18 11:58 UTC", ">required<", "3 d",
		">off<", "&lt;flag&gt;")
	for _, s := range []string{"Upstream</span>", "Edit", "/remove", "Deny entries"} {
		if strings.Contains(w.Body.String(), s) {
			t.Errorf("the user port shows %q:\n%s", s, w.Body)
		}
	}
	v.Policy.DryRun, v.Policy.DryRunUntil, v.PullWithoutToken = true, "2026-12-31T00:00:00Z", true
	v.UpstreamState.State = "upstream-unavailable"
	v.UpstreamState.Since = time.Now().Add(-12 * time.Minute).UTC().Format(time.RFC3339Nano)
	expect(t, "a mirror with problems", do(h, http.MethodGet, "/mirrors/npm-main", nil), http.StatusOK,
		"until <bdi>2026-12-31 00:00 UTC", "! not required", "<bdi>12</bdi> min")
	v.Policy.DryRunUntil, v.UpstreamState.State, v.Type = "never", "no-request", "go"
	w = do(h, http.MethodGet, "/mirrors/npm-main", nil)
	expect(t, "a mirror of go", w, http.StatusOK, ">never<", "no request yet")
	if strings.Contains(w.Body.String(), "Install scripts") {
		t.Error("a mirror of go shows install scripts")
	}
	expect(t, "no such mirror", do(h, http.MethodGet, "/mirrors/gone", nil), http.StatusNotFound, "no such mirror")
	err = errors.New("database")
	expect(t, "a mirror that cannot be read", do(h, http.MethodGet, "/mirrors/npm-main", nil),
		http.StatusInternalServerError, "cannot read")
}

func TestMirrorDetailWithoutCaller(t *testing.T) {
	m := &fakeMirrors{}
	h, err := Handler(Options{Sessions: fakeSessions{state: user.LoginState{SetupDone: true}},
		Account: &fakeAccount{noCaller: true}, Mirrors: m, Text: catalog(t),
		Viewer: func(context.Context) (user.Viewer, bool) { return user.Viewer{Name: "carol", Role: "reader"}, true }})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "no session", do(h, http.MethodGet, "/mirrors/npm-main", nil), http.StatusUnauthorized)
}
