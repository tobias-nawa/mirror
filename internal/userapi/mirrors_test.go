// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userapi

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/service/user"
)

func (f *fakeCore) ListMirrors(context.Context, user.Caller, user.Query) (user.MirrorPage, error) {
	return user.MirrorPage{Items: []user.MirrorView{{Name: "npm-main", Type: "npm"}}, Next: "n"}, f.mirrorErr
}

func (f *fakeCore) GetMirror(_ context.Context, _ user.Caller, name string) (user.MirrorView, error) {
	f.mirrorName = name
	return user.MirrorView{Name: name, Type: "npm"}, f.mirrorErr
}

func (f *fakeCore) ClientSetup(_ context.Context, _ user.Caller, name string) (user.ClientSetup, error) {
	f.mirrorName = name
	return user.ClientSetup{Mirror: name, Type: "npm"}, f.mirrorErr
}

func TestMirrorRoutes(t *testing.T) {
	f := &fakeCore{}
	h := Handler(Routes(f, Options{Port: user.UserPort}), nil)
	for _, c := range []struct{ target, want string }{
		{"/api/v1/mirrors?type=npm", `{"items":[{"name":"npm-main","type":"npm",`},
		{"/api/v1/mirrors/npm-main", `{"name":"npm-main","type":"npm",`},
		{"/api/v1/mirrors/npm-main/client-setup", `{"mirror":"npm-main","type":"npm",`},
	} {
		w := serve(h, http.MethodGet, c.target)
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s", c.target, w.Code, w.Body)
		}
	}
	if f.mirrorName != "npm-main" {
		t.Errorf("the core got the mirror %q", f.mirrorName)
	}
	// A change of a mirror is an admin route: the user port answers 405.
	if w := serve(h, http.MethodPost, "/api/v1/mirrors"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST on the user port: %d", w.Code)
	}
	f.mirrorErr = user.NewProblem("not-found", "d")
	for _, target := range []string{"/api/v1/mirrors", "/api/v1/mirrors/x", "/api/v1/mirrors/x/client-setup"} {
		if w := serve(h, http.MethodGet, target); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d %s", target, w.Code, w.Body)
		}
	}
}
