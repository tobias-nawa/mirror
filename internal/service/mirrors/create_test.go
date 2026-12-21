// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

func TestCreate(t *testing.T) {
	f := newFixture(t)
	v := f.create(npm("npm-two", Keys{"policy.cooldown": "7d", "cache.mode": "keep",
		"upstream_file_hosts": []string{"files.example"}, "upstream_file_hosts_reason": "cdn",
		"upstream_file_hosts_owner": "bob", "policy.reason": "slower"}))
	if v.Name != "npm-two" || v.Upstream != "https://registry.npmjs.org/" || v.UpstreamAuth != "none" ||
		len(v.FromFile) != 0 || v.ETag == "" || f.checked != 1 {
		t.Fatalf("view %+v, %d test requests", v, f.checked)
	}
	if got := v.Policy["cooldown"]; got.Value != "7d" || got.Source != sourceDatabase || got.Level != levelMirror {
		t.Errorf("cooldown %+v", got)
	}
	if got := v.Cache["mode"]; got.Value != "keep" || got.Source != sourceDatabase {
		t.Errorf("cache.mode %+v", got)
	}
	checkInForce(t, f, v)
}

// checkInForce checks that the mirror npm-two of v is in force, with its audit log entry and its rows.
func checkInForce(t *testing.T, f *fixture, v ConfigView) {
	t.Helper()
	// The reads find it, and the ETag of a read is the one of the answer.
	c, err := f.ops.Config(f.ctx, f.reader, "npm-two")
	if err != nil || c.ETag != v.ETag {
		t.Fatalf("config %v: %s, want %s", err, c.ETag, v.ETag)
	}
	g, err := f.ops.Get(f.ctx, f.reader, "npm-two")
	if err != nil || g.Path != "/npm/npm-two/" || g.UpstreamState.State != stateNoRequest {
		t.Errorf("get %+v %v", g, err)
	}
	entries := f.audit(audit.MirrorAdd)
	if len(entries) != 1 || entries[0].Mirror != "npm-two" || entries[0].Reason != "slower" ||
		!strings.Contains(string(entries[0].Details), `"mirrors.npm-two.policy.cooldown"`) {
		t.Fatalf("audit %+v", entries)
	}
	rows, err := f.st.SettingsUnder(f.ctx, prefix("npm-two"))
	if err != nil || len(rows) != 8 {
		t.Fatalf("rows %d %v", len(rows), err)
	}
}

func TestCreateRefuses(t *testing.T) {
	f := newFixture(t)
	secret := func(s string) CreateRequest { r := npm("x", nil); r.Secret = &s; return r }
	for name, c := range map[string]struct {
		who     service.APICaller
		req     CreateRequest
		code    string
		pointer string
	}{
		"no scope":          {f.reader, npm("x", nil), service.ProblemForbidden, ""},
		"policy scope":      {f.writer, npm("x", Keys{"policy.cooldown": "7d"}), service.ProblemForbidden, ""},
		"cache scope":       {f.writer, npm("x", Keys{"cache.mode": "keep"}), service.ProblemForbidden, ""},
		"file reference":    {f.admin, secret("file:/etc/passwd"), service.ProblemSecretReference, ""},
		"env reference":     {f.admin, secret("env:HOME"), service.ProblemSecretReference, ""},
		"literal secret":    {f.admin, secret("s"), service.ProblemInvalidRequest, "/upstream_secret"},
		"bad name":          {f.admin, npm("Bad", nil), service.ProblemInvalidRequest, "/name"},
		"file name":         {f.admin, npm("npm-main", nil), service.ProblemAlreadyExists, ""},
		"oci path word":     {f.admin, npm("blobs", nil), service.ProblemInvalidRequest, "/name"},
		"control character": {f.admin, npm("x", Keys{"policy.reason": "a\x00b"}), service.ProblemInvalidRequest, "/policy/reason"},
		"plain http": {f.admin, npm("x", Keys{"upstream": "http://registry.npmjs.org/"}),
			service.ProblemInvalidRequest, "/upstream"},
		"short cooldown": {f.admin, npm("x", Keys{"policy.cooldown": "1d"}), service.ProblemInvalidRequest,
			"/policy/cooldown"},
		"no adapter": {f.admin, CreateRequest{Name: "x", Keys: Keys{"type": "rpm",
			"upstream": "https://rpm.example.org/"}}, service.ProblemInvalidRequest, "/type"},
		"ca without host": {f.admin, npm("x", Keys{"upstream_ca_pem": "-----BEGIN CERTIFICATE-----"}),
			service.ProblemInvalidRequest, "/upstream_ca_pem"},
		"unknown key": {f.admin, npm("x", Keys{"upstream_ca_file": "/etc/ca.pem"}), service.ProblemInvalidRequest,
			"/upstream_ca_file"},
	} {
		_, err := f.ops.Create(f.ctx, c.who, body(c.req))
		if code(err) != c.code || pointer(err) != c.pointer {
			t.Errorf("%s: %v at %q", name, err, pointer(err))
		}
	}
	if _, err := f.ops.Create(f.ctx, f.admin, badBody[CreateRequest]); !errors.Is(err, errBody) {
		t.Errorf("a body that does not decode: %v", err)
	}
	if f.checked != 0 || len(f.audit(audit.MirrorAdd)) != 0 {
		t.Errorf("%d test requests, %d entries for refused requests", f.checked, len(f.audit(audit.MirrorAdd)))
	}
}

func TestCreateUpstreamFails(t *testing.T) {
	f := newFixture(t)
	f.upstream = service.NewProblem(service.ProblemUpstreamCheckFailed, "not npm")
	if _, err := f.ops.Create(f.ctx, f.admin, body(npm("x", nil))); code(err) != service.ProblemUpstreamCheckFailed {
		t.Errorf("check failed: %v", err)
	}
	// Any other error is a failure to reach the upstream, and its text is not shown.
	f.upstream = errors.New("dial tcp: secret.internal")
	_, err := f.ops.Create(f.ctx, f.admin, body(npm("x", nil)))
	if code(err) != service.ProblemUpstreamUnavailable || strings.Contains(err.Error(), "secret.internal") {
		t.Errorf("unavailable: %v", err)
	}
	if f.api.Settings().Mirrors["x"] != nil {
		t.Error("a mirror whose upstream failed is in force")
	}
}

func TestCreateWithIgnoredSettings(t *testing.T) {
	f := newFixture(t)
	f.set(func(s *config.Settings) { s.Database.IgnoreSettings = true })
	if _, err := f.ops.Create(f.ctx, f.admin, body(npm("x", nil))); code(err) != service.ProblemSettingsIgnored {
		t.Errorf("create: %v", err)
	}
}

// TestCreateRaces checks the second check under the lock: a name that a change took after the first check, and
// settings that a reload changed.
func TestCreateRaces(t *testing.T) {
	f := newFixture(t)
	f.create(npm("x", nil))
	cur := f.api.Settings()
	next := *cur
	next.Mirrors = map[string]*config.Mirror{}
	commit, _ := f.api.PrepareReload(&next)
	commit()
	// x is gone from the settings, but its rows stay: a new x replaces them, and the entry names the old values.
	f.create(npm("x", Keys{"upstream": "https://npm.example/"}))
	entries := f.audit(audit.MirrorAdd)
	if len(entries) != 2 || !strings.Contains(string(entries[0].Details), "https://npm.example/") {
		t.Fatalf("entries %+v", entries)
	}
}

func TestCAIsAuditedAsItsHash(t *testing.T) {
	f := newFixture(t)
	pem := string(f.api.CACertificatePEM())
	f.create(npm("x", Keys{"upstream": "https://npm.internal.example/", "upstream_private_host": "npm.internal.example",
		"upstream_private_host_reason": "lab", "upstream_private_host_owner": "bob", "upstream_ca_pem": pem}))
	e := f.audit(audit.MirrorAdd)
	var d struct {
		Changes []audit.Change `json:"changes"`
	}
	if len(e) != 1 || json.Unmarshal(e[0].Details, &d) != nil {
		t.Fatalf("entries %+v", e)
	}
	for _, c := range d.Changes {
		if c.Key == "mirrors.x.upstream_ca_pem" && !strings.HasPrefix(c.New, "(content) sha256 ") {
			t.Errorf("the CA in the audit log: %q", c.New)
		}
	}
	m := f.api.Settings().Mirrors["x"]
	if m.UpstreamCAPEM != pem || !m.Database {
		t.Errorf("mirror %+v", m)
	}
	if v, _ := f.ops.Config(f.ctx, f.admin, "x"); !strings.HasPrefix(v.UpstreamCAPEM, "-----BEGIN CERTIFICATE") {
		t.Errorf("the CA in the view: %q", v.UpstreamCAPEM)
	}
}

// TestCreateOverEntriesOfAnotherType: a new mirror whose name has deny entries of another package type, left from a
// mirror of that name, is refused with wrong-state, and the answer names the entry.
func TestCreateOverEntriesOfAnotherType(t *testing.T) {
	f := newFixture(t)
	var id int64
	if err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
		e, err := a.AddPolicyEntry(f.ctx, store.DenyEntries, store.PolicyEntry{Level: store.LevelMirror, Scope: "x",
			Type: "pypi", Package: "requests", Reason: "r", CreatedBy: "token:t", CreatedAt: start})
		id = e.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, err := f.ops.Create(f.ctx, f.admin, body(npm("x", nil)))
	if code(err) != service.ProblemWrongState || !strings.Contains(err.Error(), fmt.Sprintf("deny entry %d on mirror x", id)) {
		t.Errorf("create: %v", err)
	}
	if _, err := f.ops.Create(f.ctx, f.admin, body(npm("y", nil))); err != nil {
		t.Errorf("another name: %v", err)
	}
}

// TestPathOf: an OCI mirror is below /v2/, every other below its package type.
func TestPathOf(t *testing.T) {
	if got := pathOf(&config.Mirror{Type: "oci"}, "hub"); got != "/v2/hub/" {
		t.Errorf("oci: %q", got)
	}
	if got := pathOf(&config.Mirror{Type: "npm"}, "npmjs"); got != "/npm/npmjs/" {
		t.Errorf("npm: %q", got)
	}
}

// TestTakesDefaultPaths: a new OCI mirror names in its audit log entry the default mirror whose paths of its name
// it takes over (decision 0079).
func TestTakesDefaultPaths(t *testing.T) {
	oci := &config.Mirror{Type: "oci"}
	for _, c := range []struct {
		name, def string
		m         *config.Mirror
		want      bool
	}{
		{"library", "docker-hub", oci, true},
		{"library", "", oci, false},
		{"docker-hub", "docker-hub", oci, false},
		{"library", "docker-hub", &config.Mirror{Type: "npm"}, false},
	} {
		s := config.Defaults()
		if c.def != "" {
			s.Types = map[string]*config.TypeSettings{"oci": {DefaultMirror: c.def}}
		}
		got := takesDefaultPaths(s, c.name, c.m)
		if (len(got) == 1 && got[0].Value == c.def) != c.want {
			t.Errorf("%s with default %q: %+v", c.name, c.def, got)
		}
	}
}
