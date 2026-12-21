// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
)

// The parts of the contract test environment for exemptions: a mirror, a policy that lets alice approve her own
// requests, a decision that blocks every version for its cooldown, and fresh requests and exemptions for the paths.

func init() {
	for op, body := range map[string]string{
		"createMyExemptionRequest": `{"mirror":"npm-main","package":"ask-{n}","version":"1.0.0","reason":"contract test"}`,
		"approveExemptionRequest":  `{"expires":"{soon}"}`,
		"rejectExemptionRequest":   `{"reason":"contract test"}`,
		"createExemption": `{"mirror":"npm-main","package":"grant-{n}","version":"1.0.0","owner":"alice",` +
			`"reason":"contract test","expires":"{soon}"}`,
		"shortenExemption": `{"expires":"{sooner}"}`,
	} {
		writeBodies[op] = body
	}
}

// allScopes are the scopes of a machine token, exemptions.approve, and packages.release, which only a personal token
// holds: the scopes of a personal token of alice that reaches every operation.
func allScopes() []auth.Scope {
	return append(machineScopes(), auth.ExemptionsApprove, auth.PackagesRelease)
}

// contractSettings are the defaults with the mirror npm-main, with policy.approve_own_request on, because the tokens of
// the tests are all alice's, so every approval is her own, and with policy.allow_malware_release on.
func contractSettings() *config.Settings {
	s := config.Defaults()
	s.Mirrors = map[string]*config.Mirror{"npm-main": {Type: "npm", Upstream: "https://registry.npmjs.org/"}}
	on := true
	s.Policy.ApproveOwnRequest = &on
	s.Policy.AllowMalwareRelease = &on
	// The contract tests send every operation in quick succession with one token; the largest rate keeps them clear
	// of rate-limited, which tests of their own cover.
	s.API.RateLimit = 1000
	return s
}

// inCooldown decides every version as blocked by its cooldown for a day, so that every version can be asked for.
type inCooldown struct{}

func (inCooldown) StoredDecision(context.Context, string, string, string, string) (policy.Decision, error) {
	return policy.Decision{Action: policy.ActionBlock, Code: policy.CodeCooldownActive,
		Until: time.Now().Add(24 * time.Hour)}, nil
}

// exemptionTarget returns the id for a path of one request or one exemption: a new one on every call, because an
// action decides a request once. It returns "" for any other path.
func (e *apiEnv) exemptionTarget(t *testing.T, pattern string) string {
	t.Helper()
	switch {
	case strings.HasPrefix(pattern, "/api/v1/me/exemption-requests/{id}"),
		strings.HasPrefix(pattern, "/api/v1/exemption-requests/{id}"):
		return e.created(t, e.user, "/api/v1/me/exemption-requests", "createMyExemptionRequest")
	case pattern == "/api/v1/exemptions/{id}":
		return e.created(t, e.admin, "/api/v1/exemptions", "createExemption")
	}
	return ""
}

// created sends the sample body of op to base and returns the id of the object it created.
func (e *apiEnv) created(t *testing.T, h http.Handler, base, op string) string {
	t.Helper()
	w := sendBody(h, http.MethodPost, base, e.readToken(t), e.sample(op), "Content-Type", "application/json")
	loc := w.Header().Get("Location")
	if w.Code != http.StatusCreated || !strings.HasPrefix(loc, base+"/") {
		t.Fatalf("%s: %d %s", op, w.Code, w.Body)
	}
	return strings.TrimPrefix(loc, base+"/")
}
