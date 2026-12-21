// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// grow returns s with one more zero element, for a type of the core that has no name outside it.
func grow[S ~[]E, E any](s S) S { return append(s, *new(E)) }

// listMirrors returns the mirrors of the fakes on two pages: one served, and one whose upstream is down.
func listMirrors() func(admin.Query) (admin.MirrorPage, error) {
	ok := admin.MirrorView{Name: "npm-main", Type: "npm"}
	ok.Policy.Cooldown, ok.UpstreamState.State = "3d", "ok"
	down := admin.MirrorView{Name: "pypi-<b>", Type: "pypi"}
	down.UpstreamState.State = "upstream-unavailable"
	down.UpstreamState.Since = time.Now().Add(-12*time.Minute - time.Second).UTC().Format(time.RFC3339Nano)
	calls := 0
	return func(admin.Query) (admin.MirrorPage, error) {
		calls++
		if calls%2 == 1 {
			return admin.MirrorPage{Items: []admin.MirrorView{ok}, Next: "c1"}, nil
		}
		return admin.MirrorPage{Items: []admin.MirrorView{down}}, nil
	}
}

func mirrorFakes(ignore bool) (*fakeAccount, *fakeOps) {
	acc := &fakeAccount{}
	acc.mirrors.form.IgnoreSettings = ignore
	ops := &fakeOps{}
	ops.mirrors = fakeMirrors{
		list: listMirrors(),
		config: func(name string) (admin.MirrorConfig, error) {
			return admin.MirrorConfig{Name: name, Upstream: "https://registry.npmjs.org/"}, nil
		},
		setup: func(name string) (admin.ClientSetup, error) {
			s := admin.ClientSetup{Mirror: name, Type: "npm", RepositoryURL: "https://mirror.example.org:6477/npm/" +
				name + "/", PullWithoutToken: true}
			s.Snippets = grow(s.Snippets)
			s.Snippets[0].Client, s.Snippets[0].File, s.Snippets[0].Content = "npm", ".npmrc", "registry=<x>"
			return s, nil
		},
		ca: func() ([]byte, error) { return nil, admin.NewProblem(admin.ProblemNotFound, "no CA") },
	}
	return acc, ops
}

func TestMirrorListAdmin(t *testing.T) {
	acc, ops := mirrorFakes(false)
	h := pagesHandler(t, "admin", acc, ops)
	w := do(h, http.MethodGet, "/mirrors", nil)
	expect(t, "the list of an admin", w, http.StatusOK, "Mirrors <bdi>2</bdi>", `href="/mirrors/new"`,
		"<bdi>registry.npmjs.org</bdi>", "<bdi>3</bdi> days", "upstream-unavailable <bdi>12</bdi> min",
		"pypi-&lt;b&gt;", `href="/mirrors/pypi-%3cb%3e"`)
	if strings.Contains(w.Body.String(), "<b>") {
		t.Errorf("an unescaped name:\n%s", w.Body)
	}
	acc, ops = mirrorFakes(false)
	w = do(pagesHandler(t, "security-admin", acc, ops), http.MethodGet, "/mirrors", nil)
	expect(t, "the list of a security admin", w, http.StatusOK, "Mirrors <bdi>2</bdi>")
	if strings.Contains(w.Body.String(), "/mirrors/new") {
		t.Errorf("a security admin may add a mirror:\n%s", w.Body)
	}
	acc, ops = mirrorFakes(true)
	w = do(pagesHandler(t, "admin", acc, ops), http.MethodGet, "/mirrors", nil)
	expect(t, "ignore_settings", w, http.StatusOK, "<code>database.ignore_settings</code>", "Add mirror off")
	if strings.Contains(w.Body.String(), `href="/mirrors/new"`) {
		t.Errorf("Add mirror with ignore_settings:\n%s", w.Body)
	}
}

func TestMirrorListAdminRefused(t *testing.T) {
	acc, ops := mirrorFakes(false)
	ops.mirrors.config = func(string) (admin.MirrorConfig, error) {
		return admin.MirrorConfig{}, admin.NewProblem(admin.ProblemForbidden, "no settings.read")
	}
	expect(t, "the upstream cannot be read", do(pagesHandler(t, "admin", acc, ops), http.MethodGet, "/mirrors", nil),
		http.StatusForbidden, "cannot read:")
	acc, ops = mirrorFakes(false)
	ops.mirrors.list = func(admin.Query) (admin.MirrorPage, error) { return admin.MirrorPage{}, errors.New("disk") }
	h := pagesHandler(t, "admin", acc, ops)
	expect(t, "the list cannot be read", do(h, http.MethodGet, "/mirrors", nil), http.StatusInternalServerError,
		"cannot read:")
	expect(t, "the setup cannot list", do(h, http.MethodGet, "/client-setup", nil), http.StatusInternalServerError,
		"cannot read:")
	acc, ops = mirrorFakes(false)
	acc.noCaller = true
	h = pagesHandler(t, "admin", acc, ops)
	expect(t, "no caller", do(h, http.MethodGet, "/mirrors", nil), http.StatusUnauthorized)
	expect(t, "no caller on the setup", do(h, http.MethodGet, "/client-setup", nil), http.StatusUnauthorized)
	expect(t, "no caller on a mirror", do(h, http.MethodGet, "/client-setup?mirror=npm-main", nil),
		http.StatusUnauthorized)
}

func TestClientSetupAdmin(t *testing.T) {
	acc, ops := mirrorFakes(false)
	h := pagesHandler(t, "admin", acc, ops)
	expect(t, "the setup", do(h, http.MethodGet, "/client-setup?mirror=pypi-%3Cb%3E", nil), http.StatusOK,
		`value="pypi-&lt;b&gt;" selected`, "https://mirror.example.org:6477/npm/pypi-&lt;b&gt;/",
		"registry=&lt;x&gt;", "certificate of the operator")
	expect(t, "no CA", do(h, http.MethodGet, "/ca.crt", nil), http.StatusNotFound, "cannot read:")
	ops.mirrors.list = func(admin.Query) (admin.MirrorPage, error) { return admin.MirrorPage{}, nil }
	expect(t, "no mirror", do(h, http.MethodGet, "/client-setup", nil), http.StatusOK, `href="/mirrors/new"`)
	acc.mirrors.form.IgnoreSettings = true
	if w := do(h, http.MethodGet, "/client-setup", nil); strings.Contains(w.Body.String(), "/mirrors/new") {
		t.Errorf("Add mirror with ignore_settings:\n%s", w.Body)
	}
}
