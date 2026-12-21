// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

// contractFile is the config file of the contract tests: the defaults with the mirror npm-main, with
// policy.approve_own_request on, as the tokens of the tests are all alice's, so every approval is her own, and with
// policy.allow_malware_release on.
const contractFile = `version = 1

[policy]
approve_own_request = true
approve_own_request_reason = "the contract tests approve their own requests"
approve_own_request_owner = "alice"
allow_malware_release = true
allow_malware_release_reason = "the contract tests release reported versions"
allow_malware_release_owner = "alice"

[mirrors.npm-main]
type = "npm"
upstream = "https://registry.npmjs.org/"
`

func init() {
	for op, body := range map[string]string{
		"createPin":              `{"mirror":"npm-main","package":"pin-{n}","version":"1.0.0"}`,
		"createPrivateNamespace": `{"type":"npm","namespace":"@ns-{n}/*"}`,
		"updateSettings":         `{"policy.reason":"contract test {n}"}`,
	} {
		writeBodies[op] = body
	}
}

// scopedBodies are sample bodies of an operation whose keys need the one scope they are listed under: each key of
// updateSettings needs the scope that owns its table.
var scopedBodies = map[string]map[string]string{
	"updateSettings": {
		"policy.write": `{"policy.reason":"contract test {n}"}`,
		"mirrors.write": `{"mirrors.npm-main.upstream_file_hosts":["files.example"],` +
			`"mirrors.npm-main.upstream_file_hosts_reason":"contract test {n}",` +
			`"mirrors.npm-main.upstream_file_hosts_owner":"alice"}`,
		"cache.write": `{"mirrors.npm-main.cache.max_unused":"{n}d"}`,
	},
}

// bodyFor returns the sample body of op for a token with scope, or the one of writeBodies.
func bodyFor(op, scope string) string {
	if b, ok := scopedBodies[op][scope]; ok {
		return b
	}
	return writeBodies[op]
}

// testApplier puts a change of the settings in force as cmd/mirror does, on the contract file: it loads the file
// with the stored state, prepares the API part, and commits once write returned.
type testApplier struct {
	mu  sync.Mutex
	api *service.API
}

func (a *testApplier) Apply(ctx context.Context, stored func(context.Context) (config.Stored, error),
	write func(old, next *config.Settings) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, err := stored(ctx)
	if err != nil {
		return err
	}
	next, err := config.LoadStored("mirror.toml", []byte(contractFile), st)
	if err != nil {
		return err
	}
	commit, err := a.api.PrepareReload(next)
	if err != nil {
		return &service.Refused{Msg: err.Error()}
	}
	if err := write(a.api.Settings(), next); err != nil {
		return err
	}
	commit()
	return nil
}

func (a *testApplier) Hold(_ context.Context, fn func(*config.Settings) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return fn(a.api.Settings())
}

// settingsTarget returns the id of a new pin or private namespace for a path of one of them.
func (e *apiEnv) settingsTarget(t *testing.T, pattern string) string {
	t.Helper()
	switch pattern {
	case "/api/v1/pins/{id}":
		return e.created(t, e.admin, "/api/v1/pins", "createPin")
	case "/api/v1/private-namespaces/{id}":
		return e.created(t, e.admin, "/api/v1/private-namespaces", "createPrivateNamespace")
	}
	return ""
}

// TestSettingsETagIsTheHashOfTheAnswer: the ETag of listSettings is the hash of the answer without a filter.
func TestSettingsETagIsTheHashOfTheAnswer(t *testing.T) {
	e := newAPIEnv(t, true)
	w := send(e.admin, http.MethodGet, "/api/v1/settings", e.readToken(t))
	if w.Code != http.StatusOK || w.Header().Get("ETag") != hashOf(strings.TrimSpace(w.Body.String())) {
		t.Errorf("%d ETag %s: %.200s", w.Code, w.Header().Get("ETag"), w.Body)
	}
}

// hashOf is the ETag of an answer: the first 32 hex digits of the sha256 of its body, quoted.
func hashOf(body string) string {
	sum := sha256.Sum256([]byte(body))
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}
