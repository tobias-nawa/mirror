// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Tests that need several packages live here, next to the planned layers test, because test files follow the
// rows of the layer table (docs/concepts/06-architecture.md, "Layer rules"): repoapi may not import an adapter.
package internal_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/gomod"
	"github.com/tobias-nawa/mirror/internal/repoapi"
)

// parsingCore does what the core does before any I/O: it checks the token, then parses through the adapter. A
// path in blocked gets the block cooldown-active; any other parsed request gets a body.
type parsingCore struct {
	blocked map[string]bool
	parsed  []ecosystem.Request
}

func (c *parsingCore) Serve(_ context.Context, req repoapi.Request) repoapi.Answer {
	if req.Token.Reveal() != "mirror_pull_1_good" {
		return repoapi.Answer{Outcome: repoapi.OutcomeUnauthenticated}
	}
	if req.Mirror != "main" {
		return repoapi.Answer{Outcome: repoapi.OutcomeRefuse, Code: ecosystem.CodeNotFound,
			Message: "no mirror of this name"}
	}
	p, err := req.Adapter.Parse(req.Method, req.Path, req.Accept)
	var e *ecosystem.Error
	if errors.As(err, &e) {
		return repoapi.Answer{Outcome: repoapi.OutcomeRefuse, Code: e.Code, Message: e.Msg}
	}
	c.parsed = append(c.parsed, p)
	if c.blocked[req.Path] {
		return repoapi.Answer{Outcome: repoapi.OutcomeRefuse, Parsed: p, Code: "cooldown-active",
			Message: "example.com/m v1.0.0 was published 1 day ago and the cooldown is 3 days"}
	}
	ct := "application/zip"
	if p.Kind == ecosystem.KindMetadata {
		ct = "text/plain; charset=utf-8"
	}
	return repoapi.Answer{Outcome: repoapi.OutcomeServe, Body: io.NopCloser(strings.NewReader("zip")),
		ContentType: ct, Length: 3}
}

func TestRepoapiWithGomod(t *testing.T) {
	t.Parallel()
	const zip = "example.com/m/@v/v1.0.0.zip"
	core := &parsingCore{blocked: map[string]bool{"example.com/m/@v/v1.0.1.zip": true}}
	h := repoapi.New(core, repoapi.Options{Adapters: []ecosystem.Adapter{gomod.New(gomod.Options{})}})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	cases := []struct {
		name   string
		method string
		path   string
		token  string
		status int
		ctype  string
		body   string // prefix
	}{
		{"file", "GET", "/go/main/" + zip, "mirror_pull_1_good", 200, "application/zip", "zip"},
		{"head", "HEAD", "/go/main/" + zip, "mirror_pull_1_good", 200, "application/zip", ""},
		{"list", "GET", "/go/main/example.com/m/@v/list", "mirror_pull_1_good", 200, "text/plain", ""},
		{"blocked is 403, never 404", "GET", "/go/main/example.com/m/@v/v1.0.1.zip", "mirror_pull_1_good", 403,
			"text/plain", "cooldown-active: example.com/m v1.0.0 was published"},
		{"unknown path", "GET", "/go/main/sumdb/sum.golang.org/lookup/x", "mirror_pull_1_good", 404,
			"text/plain", "not-found: "},
		{"unknown mirror", "GET", "/go/other/" + zip, "mirror_pull_1_good", 404, "text/plain", "not-found: "},
		{"bad mirror name", "GET", "/go/Main/" + zip, "", 404, "text/plain", "not-found: the path has no valid"},
		{"no token", "GET", "/go/main/" + zip, "", 401, "text/plain", "unauthenticated: "},
		{"wrong token", "GET", "/go/main/" + zip, "mirror_pull_1_bad", 401, "text/plain", "unauthenticated: "},
		{"post", "POST", "/go/main/" + zip, "mirror_pull_1_good", 405, "text/plain", "method not allowed"},
		{"admin path", "GET", "/admin/main/x", "mirror_pull_1_good", 404, "text/plain", "not found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, srv.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.token != "" {
				// The go command sends the credentials of GOPROXY or .netrc as Basic authentication
				// (https://go.dev/ref/mod#private-module-proxy-auth).
				req.SetBasicAuth("token", tc.token)
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.status || !strings.HasPrefix(string(b), tc.body) {
				t.Fatalf("got %d %q, want %d %q", resp.StatusCode, b, tc.status, tc.body)
			}
			if !strings.HasPrefix(resp.Header.Get("Content-Type"), tc.ctype) {
				t.Fatalf("Content-Type %q, want %q", resp.Header.Get("Content-Type"), tc.ctype)
			}
			if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") !=
				"nosniff" {
				t.Fatalf("headers %v", resp.Header)
			}
		})
	}
	if len(core.parsed) != 4 || core.parsed[0].Kind != ecosystem.KindFile || core.parsed[0].Path != zip {
		t.Fatalf("parsed %+v", core.parsed)
	}
}
