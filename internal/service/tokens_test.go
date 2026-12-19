// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/repoapi"
)

// issue creates a machine token as an operator on the host and returns it as the client sends it.
func issue(t *testing.T, m *auth.Manager, req auth.TokenRequest) string {
	t.Helper()
	req.Machine = true
	tk, err := m.CreateToken(context.Background(), auth.LocalActor("root"), req)
	if err != nil {
		t.Fatalf("CreateToken %s: %v", req.Name, err)
	}
	return tk.Secret.Reveal()
}

func TestTokenCheckOfAuth(t *testing.T) {
	st, bs, _ := openStores(t)
	m, err := auth.NewManager(st, auth.DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pull := issue(t, m, auth.TokenRequest{Kind: auth.PullToken, Name: "ci"})
	other := issue(t, m, auth.TokenRequest{Kind: auth.PullToken, Name: "other", Mirrors: []string{"other"}})
	api := issue(t, m, auth.TokenRequest{Kind: auth.APIToken, Name: "api", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	tokens := NewTokens(m)

	who, err := tokens.Authenticate(ctx, pull)
	if err != nil || who.TokenID == "" {
		t.Fatalf("Authenticate(pull) = %+v, %v", who, err)
	}
	if err := tokens.MayPull(ctx, who, "main"); err != nil {
		t.Errorf("MayPull(main): %v", err)
	}
	who, err = tokens.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	if err := tokens.MayPull(ctx, who, "main"); !errors.Is(err, ErrForbidden) {
		t.Errorf("MayPull of a token for another mirror: %v", err)
	}
	for name, tok := range map[string]string{"api token": api, "unknown": pull + "0", "empty": ""} {
		if _, err := tokens.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Authenticate(%s): %v", name, err)
		}
	}
	if err := tokens.MayPull(ctx, Caller{TokenID: "x"}, "main"); !errors.Is(err, ErrForbidden) {
		t.Errorf("MayPull of a caller Tokens did not make: %v", err)
	}

	// Through the repository port: the token in Basic authentication, as pip and cargo send it.
	s := config.Defaults()
	s.Repository.PublicURL = "https://mirror.example"
	s.Mirrors["main"] = &config.Mirror{Type: "pypi", Upstream: "https://pypi.example/"}
	log, err := audit.New(ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	core, err := New(Options{Settings: s, Store: st, Blobs: bs, Audit: log, Auth: tokens,
		Upstreams: map[string]Doer{"main": http.DefaultClient}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(repoapi.New(core, repoapi.Options{Adapters: []ecosystem.Adapter{
		&fakeAdapter{typ: "pypi", rewrites: true}}}))
	t.Cleanup(srv.Close)
	for tok, want := range map[string]int{pull: http.StatusOK, api: http.StatusUnauthorized,
		other: http.StatusForbidden} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/pypi/main/root", nil)
		req.SetBasicAuth("ci", tok)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("status = %d, want %d", resp.StatusCode, want)
		}
	}
}
