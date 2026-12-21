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

// mirrorViews are the mirrors of the fakes: one served, one in a dry run, one whose upstream is down.
func mirrorViews() []user.MirrorView {
	return []user.MirrorView{
		{Name: "go-main", Type: "go"},
		{Name: "npm-<b>", Type: "npm"},
		{Name: "pypi-html", Type: "pypi"},
	}
}

// grow returns s with one more zero element, for a type of the core that has no name outside it.
func grow[S ~[]E, E any](s S) S { return append(s, *new(E)) }

func fakeMirrorOps(t *testing.T) *fakeMirrors {
	t.Helper()
	views := mirrorViews()
	views[0].Policy.Cooldown, views[0].UpstreamState.State = "3d", "ok"
	views[1].Policy.DryRun, views[1].Policy.DryRunUntil = true, "2026-12-31T00:00:00Z"
	views[2].Policy.Cooldown, views[2].UpstreamState.State = "7d", "upstream-unavailable"
	views[2].UpstreamState.Since = time.Now().Add(-12*time.Minute - time.Second).UTC().Format(time.RFC3339Nano)
	calls := 0
	return &fakeMirrors{
		list: func(user.Query) (user.MirrorPage, error) {
			calls++
			if calls%2 == 1 {
				return user.MirrorPage{Items: views[:1], Next: "c1"}, nil
			}
			return user.MirrorPage{Items: views[1:]}, nil
		},
		setup: func(name string) (user.ClientSetup, error) {
			if name == "gone" {
				return user.ClientSetup{}, user.NewProblem(user.ProblemNotFound, "no mirror has this name")
			}
			s := user.ClientSetup{Mirror: name, Type: "go", RepositoryURL: "https://mirror.example.org:6477/go/" + name + "/"}
			s.CA.Needed, s.CA.SHA256Fingerprint = true, "e3b0c442"
			s.Snippets = grow(s.Snippets)
			s.Snippets[0].Client, s.Snippets[0].File, s.Snippets[0].Content = "go", "shell", "go env -w 'GOPROXY=x'"
			return s, nil
		},
		ca: func() ([]byte, error) { return []byte("-----BEGIN CERTIFICATE-----\n"), nil },
	}
}

func mirrorHandler(t *testing.T, m *fakeMirrors) http.Handler {
	t.Helper()
	h, err := Handler(Options{Sessions: fakeSessions{state: user.LoginState{SetupDone: true, LocalAccounts: true}},
		Account: &fakeAccount{}, Mirrors: m, Text: catalog(t), Viewer: func(context.Context) (user.Viewer, bool) {
			return user.Viewer{Name: "carol", Role: "developer"}, true
		}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestMirrorList(t *testing.T) {
	h := mirrorHandler(t, fakeMirrorOps(t))
	w := do(h, http.MethodGet, "/mirrors", nil)
	expect(t, "the list", w, http.StatusOK, "Mirrors <bdi>3</bdi>", `href="/mirrors/go-main"`, "<bdi>3</bdi> days",
		"ok", "dry run until <bdi>2026-12-31</bdi>", `class="danger"`, "upstream-unavailable <bdi>12</bdi> min",
		"npm-&lt;b&gt;", "none")
	if strings.Contains(w.Body.String(), "<b>") || strings.Contains(w.Body.String(), "Upstream") {
		t.Errorf("an unescaped name or the upstream on the user port:\n%s", w.Body)
	}
	broken := fakeMirrorOps(t)
	broken.list = func(user.Query) (user.MirrorPage, error) { return user.MirrorPage{}, errors.New("disk") }
	expect(t, "a list that cannot be read", do(mirrorHandler(t, broken), http.MethodGet, "/mirrors", nil),
		http.StatusInternalServerError, "cannot read:")
	none := &fakeAccount{noCaller: true}
	h2, err := Handler(Options{Sessions: fakeSessions{state: user.LoginState{SetupDone: true}}, Account: none,
		Mirrors: fakeMirrorOps(t), Text: catalog(t), Viewer: func(context.Context) (user.Viewer, bool) {
			return user.Viewer{Name: "carol", Role: "reader"}, true
		}})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "no caller", do(h2, http.MethodGet, "/mirrors", nil), http.StatusUnauthorized)
	expect(t, "no caller on client setup", do(h2, http.MethodGet, "/client-setup?mirror=go-main", nil),
		http.StatusUnauthorized)
}

func TestClientSetup(t *testing.T) {
	h := mirrorHandler(t, fakeMirrorOps(t))
	expect(t, "the setup", do(h, http.MethodGet, "/client-setup", nil), http.StatusOK,
		`value="go-main" selected`, "https://mirror.example.org:6477/go/go-main/", "Create pull token",
		"e3b0c442", "go env -w &#39;GOPROXY=x&#39;")
	expect(t, "a mirror that does not exist", do(h, http.MethodGet, "/client-setup?mirror=gone", nil),
		http.StatusNotFound, "cannot read:")
	w := do(h, http.MethodGet, "/ca.crt", nil)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-pem-file" {
		t.Errorf("ca.crt: %d %v", w.Code, w.Header())
	}
}
