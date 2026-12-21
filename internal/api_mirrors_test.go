// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The parts of the contract test environment for mirrors: an upstream that answers every test request, the
// mirror npm-main of the config file for the reads, and a new mirror of the database for each change.

func init() {
	writeBodies["createMirror"] = `{"name":"m-{n}","type":"npm","upstream":"https://registry.npmjs.org/"}`
	writeBodies["updateMirror"] = `{"upstream":"https://registry.npmjs.org/{n}/"}`
}

// upstreamAnswers is the test request of the tests: every upstream answers as its package type does.
func upstreamAnswers(context.Context, string, *config.Mirror) error { return nil }

// mirrorTarget returns the mirror for a path of one mirror: a new mirror of the database for its keys, which a
// change of a mirror of the file refuses, and npm-main for the other paths. It returns "" for any other path.
func (e *apiEnv) mirrorTarget(t *testing.T, pattern string) string {
	t.Helper()
	switch {
	case !strings.Contains(pattern, "{mirror}"):
		return ""
	case !strings.HasSuffix(pattern, "/config"):
		return "npm-main"
	}
	w := sendBody(e.admin, http.MethodPost, "/api/v1/mirrors", e.readToken(t), e.sample("createMirror"),
		"Content-Type", "application/json")
	loc := w.Header().Get("Location")
	if w.Code != http.StatusCreated || !strings.HasSuffix(loc, "/config") {
		t.Fatalf("add a mirror: %d %s", w.Code, w.Body)
	}
	return strings.TrimSuffix(strings.TrimPrefix(loc, "/api/v1/mirrors/"), "/config")
}

// mirrorCall is one request of TestMirrorRules and the problem it gets.
type mirrorCall struct {
	method, target, body string
	status               int
	code, pointer        string
}

// TestMirrorRules sends the changes that the rules of docs/concepts/08-api.md and 07-configuration.md refuse, and
// checks that no answer and no audit log entry holds the secret of a request.
func TestMirrorRules(t *testing.T) {
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", allScopes()...)
	// Built at run time, so that no secret scanner takes the test for a leak.
	secret := strings.Repeat("k", 4) + "-upstream-" + strings.Repeat("9", 6)
	before := e.lastAudit(t)
	db := e.mirrorTarget(t, "/api/v1/mirrors/{mirror}/config")
	create := func(extra string) string {
		return `{"name":"x-1","type":"npm","upstream":"https://registry.npmjs.org/"` + extra + `}`
	}
	calls := []mirrorCall{
		{"POST", "/api/v1/mirrors", create(`,"upstream_secret":"file:/etc/passwd"`), 400, "secret-reference-refused", ""},
		{"POST", "/api/v1/mirrors", create(`,"upstream_secret":"env:HOME"`), 400, "secret-reference-refused", ""},
		{"POST", "/api/v1/mirrors", create(`,"upstream_secret":"` + secret + `"`), 400, "invalid-request",
			"/upstream_secret"},
		{"POST", "/api/v1/mirrors", create(`,"upstream_ca_file":"/etc/ssl/ca.pem"`), 400, "invalid-request",
			"/upstream_ca_file"},
		{"POST", "/api/v1/mirrors", create(`,"upstream_ca_pem":"-----BEGIN CERTIFICATE-----\nMA==\n"`), 400,
			"invalid-request", "/upstream_ca_pem"},
		{"POST", "/api/v1/mirrors", `{"name":"npm-main","type":"npm","upstream":"https://registry.npmjs.org/"}`, 409,
			"already-exists", ""},
		{"POST", "/api/v1/mirrors", `{"name":"-x","type":"npm","upstream":"https://registry.npmjs.org/"}`, 400,
			"invalid-request", "/name"},
		{"POST", "/api/v1/mirrors", `{"name":"x-1","type":"npm","upstream":"http://registry.npmjs.org/"}`, 400,
			"invalid-request", "/upstream"},
		{"POST", "/api/v1/mirrors", `{"name":"x-1","type":"oci","upstream":"https://registry-1.docker.io/"}`, 400,
			"invalid-request", "/type"},
		{"PATCH", "/api/v1/mirrors/npm-main/config", `{"upstream":"https://b.example/"}`, 409, "set-in-file", ""},
		{"DELETE", "/api/v1/mirrors/npm-main/config", "", 409, "set-in-file", ""},
		{"PATCH", "/api/v1/mirrors/" + db + "/config", `{"upstream_secret":"` + secret + `"}`, 400,
			"invalid-request", "/upstream_secret"},
		{"PATCH", "/api/v1/mirrors/" + db + "/config", `{"upstream":null}`, 400, "invalid-request", "/upstream"},
		{"PATCH", "/api/v1/mirrors/" + db + "/config", `{"type":"pypi"}`, 400, "invalid-request", "/type"},
		{"PATCH", "/api/v1/mirrors/nobody/config", `{"upstream":"https://b.example/"}`, 404, "not-found", ""},
	}
	for _, c := range calls {
		w := e.mirrorSend(t, tok, c)
		if strings.Contains(w.Body.String(), secret) {
			t.Errorf("%s %s: the answer holds the secret", c.method, c.target)
		}
		if w.Code != c.status || problemCode(w.Body.Bytes()) != c.code ||
			c.pointer != "" && !strings.Contains(w.Body.String(), `"pointer":"`+c.pointer+`"`) {
			t.Errorf("%s %s %s: %d %s", c.method, c.target, c.body, w.Code, w.Body)
		}
	}
	for _, path := range []string{"/api/v1/mirrors", "/api/v1/mirrors/" + db, "/api/v1/mirrors/" + db + "/config",
		"/api/v1/mirrors/" + db + "/client-setup"} {
		if w := send(e.admin, http.MethodGet, path, tok); w.Code != http.StatusOK ||
			strings.Contains(w.Body.String(), secret) {
			t.Errorf("GET %s: %d %s", path, w.Code, w.Body)
		}
	}
	rows, err := e.st.AuditEntries(context.Background(), store.AuditFilter{},
		store.AuditPage{After: before, Oldest: true, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if strings.Contains(string(r.Details), secret) || strings.Contains(r.Reason, secret) {
			t.Errorf("the audit log entry %s holds the secret", r.Kind)
		}
	}
}

// mirrorSend sends c with the ETag of its mirror, read first, for a change.
func (e *apiEnv) mirrorSend(t *testing.T, tok string, c mirrorCall) *httptest.ResponseRecorder {
	t.Helper()
	headers := []string{"Content-Type", bodyType(c.method)}
	if c.method != http.MethodPost {
		tag := send(e.admin, http.MethodGet, c.target, tok).Header().Get("ETag")
		if tag == "" {
			tag = `"00000000000000000000000000000000"`
		}
		headers = append(headers, "If-Match", tag)
	}
	return sendBody(e.admin, c.method, c.target, tok, c.body, headers...)
}

// TestMirrorLifecycle adds a mirror, reads it on both ports, changes it, and removes it, with the audit log entry of
// each change.
func TestMirrorLifecycle(t *testing.T) {
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", allScopes()...)
	name := e.mirrorTarget(t, "/api/v1/mirrors/{mirror}/config")
	cfg := "/api/v1/mirrors/" + name + "/config"
	w := send(e.user, http.MethodGet, "/api/v1/mirrors/"+name+"/client-setup", tok)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `registry=https://localhost:`) ||
		!strings.Contains(w.Body.String(), `/npm/`+name+`/`) ||
		!strings.Contains(w.Body.String(), `export MIRROR_TOKEN='\u003ctoken\u003e'`) {
		t.Errorf("client setup: %d %s", w.Code, w.Body)
	}
	if w := send(e.user, http.MethodGet, cfg, tok); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Errorf("the keys of a mirror on the user port: %d", w.Code)
	}
	e.changeAndRemove(t, tok, name)
}

// changeAndRemove changes the upstream of the mirror name, removes it, and checks the two audit log entries.
func (e *apiEnv) changeAndRemove(t *testing.T, tok, name string) {
	t.Helper()
	cfg := "/api/v1/mirrors/" + name + "/config"
	before := e.lastAudit(t)
	w := e.mirrorSend(t, tok, mirrorCall{method: "PATCH", target: cfg, body: `{"upstream":"https://b.example/"}`})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"upstream":"https://b.example/"`) {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	if w := e.mirrorSend(t, tok, mirrorCall{method: "DELETE", target: cfg}); w.Code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	if w := send(e.user, http.MethodGet, "/api/v1/mirrors/"+name, tok); w.Code != http.StatusNotFound {
		t.Errorf("a removed mirror: %d", w.Code)
	}
	rows, err := e.st.AuditEntries(context.Background(), store.AuditFilter{},
		store.AuditPage{After: before, Oldest: true, Limit: 100})
	if err != nil || len(rows) != 2 || rows[0].Kind != "mirror.change" || rows[1].Kind != "mirror.remove" ||
		rows[0].Mirror != name || !strings.Contains(string(rows[0].Details), "https://b.example/") {
		t.Fatalf("audit: %v %+v", err, rows)
	}
}

// TestUpdateMirrorScopes: the patch of updateMirror holds no key of the policy table, so it needs mirrors.write
// before its body is read; policy.write alone gets forbidden for every patch, and a policy member is unknown.
func TestUpdateMirrorScopes(t *testing.T) {
	e := newAPIEnv(t, true)
	target := "/api/v1/mirrors/" + e.mirrorTarget(t, "/api/v1/mirrors/{mirror}/config") + "/config"
	patch := func(token, body string) *httptest.ResponseRecorder {
		tag := send(e.admin, http.MethodGet, target, e.readToken(t)).Header().Get("ETag")
		return sendBody(e.admin, http.MethodPatch, target, token, body, "Content-Type", "application/merge-patch+json",
			"If-Match", tag)
	}
	policy := e.token(t, "policy", auth.PolicyWrite, auth.SettingsRead)
	for name, body := range map[string]string{
		"upstream": `{"upstream":"https://registry.npmjs.org/a/"}`,
		"policy":   `{"policy":{"install_scripts":"block"}}`,
		"mixed":    `{"upstream":"https://registry.npmjs.org/b/","policy":{"install_scripts":"block"}}`,
	} {
		if w := patch(policy, body); w.Code != http.StatusForbidden || problemCode(w.Body.Bytes()) != "forbidden" {
			t.Errorf("%s with policy.write: %d %s", name, w.Code, w.Body)
		}
	}
	both := e.token(t, "both", auth.MirrorsWrite, auth.PolicyWrite, auth.SettingsRead)
	if w := patch(both, `{"policy":{"install_scripts":"flag"}}`); w.Code != http.StatusBadRequest {
		t.Errorf("a policy member: %d %s", w.Code, w.Body)
	}
	if w := patch(both, `{"upstream":"https://registry.npmjs.org/c/"}`); w.Code != http.StatusOK {
		t.Errorf("an upstream with both scopes: %d %s", w.Code, w.Body)
	}
}
