// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

func TestUpdate(t *testing.T) {
	f := newFixture(t)
	v := f.create(npm("x", Keys{"pull_without_token": true, "pull_without_token_reason": "lab",
		"pull_without_token_owner": "bob"}))
	// A change that does not reach the upstream sends no test request; null removes a key.
	v, err := f.ops.Update(f.ctx, f.admin, "x", []string{v.ETag}, body(PatchRequest{
		Null: []string{"pull_without_token", "pull_without_token_reason", "pull_without_token_owner"}}))
	if err != nil || v.PullWithoutToken || f.checked != 1 {
		t.Fatalf("update %+v %v, %d test requests", v, err, f.checked)
	}
	v, err = f.ops.Update(f.ctx, f.admin, "x", []string{v.ETag},
		body(PatchRequest{Set: Keys{"upstream": "https://npm.example/"}}))
	if err != nil || v.Upstream != "https://npm.example/" || f.checked != 2 {
		t.Fatalf("update %+v %v, %d test requests", v, err, f.checked)
	}
	e := f.audit(audit.MirrorChange)
	if len(e) != 2 || !strings.Contains(string(e[0].Details), "https://npm.example/") ||
		!strings.Contains(string(e[1].Details), "pull_without_token") {
		t.Fatalf("entries %+v", e)
	}
	if err := f.ops.Delete(f.ctx, f.admin, "x", []string{v.ETag}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ops.Get(f.ctx, f.admin, "x"); code(err) != service.ProblemNotFound {
		t.Errorf("a removed mirror: %v", err)
	}
	if rows, _ := f.st.SettingsUnder(f.ctx, prefix("x")); len(rows) != 0 || len(f.audit(audit.MirrorRemove)) != 1 {
		t.Errorf("%d rows after the removal", len(rows))
	}
}

func TestUpdateRefuses(t *testing.T) {
	f := newFixture(t)
	tag := f.create(npm("x", nil)).ETag
	fileTag := mustConfig(t, f, "npm-main").ETag
	secret := "s"
	for name, c := range map[string]struct {
		who     service.APICaller
		mirror  string
		ifMatch []string
		req     PatchRequest
		code    string
		pointer string
	}{
		"no scope":       {f.reader, "x", []string{tag}, PatchRequest{Set: Keys{"upstream": "https://a.example/"}}, service.ProblemForbidden, ""},
		"secret":         {f.admin, "x", []string{tag}, PatchRequest{Secret: &secret}, service.ProblemInvalidRequest, "/upstream_secret"},
		"empty":          {f.admin, "x", []string{tag}, PatchRequest{}, service.ProblemInvalidRequest, ""},
		"no change":      {f.admin, "x", []string{tag}, PatchRequest{Set: Keys{"upstream": "https://registry.npmjs.org/"}, Null: []string{"upstream_user"}}, service.ProblemInvalidRequest, ""},
		"null upstream":  {f.admin, "x", []string{tag}, PatchRequest{Null: []string{"upstream"}}, service.ProblemInvalidRequest, "/upstream"},
		"bad text":       {f.admin, "x", []string{tag}, PatchRequest{Set: Keys{"upstream_user": "a\nb"}}, service.ProblemInvalidRequest, "/upstream_user"},
		"no if-match":    {f.admin, "x", nil, PatchRequest{Set: Keys{"upstream": "https://a.example/"}}, service.ProblemPreconditionRequired, ""},
		"stale":          {f.admin, "x", []string{`"0"`}, PatchRequest{Set: Keys{"upstream": "https://a.example/"}}, service.ProblemPreconditionFailed, ""},
		"unknown mirror": {f.admin, "nobody", []string{tag}, PatchRequest{Set: Keys{"upstream": "https://a.example/"}}, service.ProblemNotFound, ""},
		"file mirror":    {f.admin, "npm-main", []string{fileTag}, PatchRequest{Set: Keys{"upstream": "https://a.example/"}}, service.ProblemSetInFile, ""},
		"plain http":     {f.admin, "x", []string{tag}, PatchRequest{Set: Keys{"upstream": "http://a.example/"}}, service.ProblemInvalidRequest, "/upstream"},
	} {
		_, err := f.ops.Update(f.ctx, c.who, c.mirror, c.ifMatch, body(c.req))
		if code(err) != c.code || pointer(err) != c.pointer {
			t.Errorf("%s: %v at %q", name, err, pointer(err))
		}
	}
	if _, err := f.ops.Update(f.ctx, f.admin, "x", []string{tag}, badBody[PatchRequest]); !errors.Is(err, errBody) {
		t.Errorf("a body that does not decode: %v", err)
	}
	f.upstream = service.NewProblem(service.ProblemUpstreamCheckFailed, "no")
	if _, err := f.ops.Update(f.ctx, f.admin, "x", []string{tag},
		body(PatchRequest{Set: Keys{"upstream": "https://a.example/"}})); code(err) != service.ProblemUpstreamCheckFailed {
		t.Errorf("upstream: %v", err)
	}
	for name, c := range map[string]struct {
		who    service.APICaller
		mirror string
		tag    string
		code   string
	}{
		"no scope":    {f.reader, "x", tag, service.ProblemForbidden},
		"stale":       {f.admin, "x", `"0"`, service.ProblemPreconditionFailed},
		"file mirror": {f.admin, "npm-main", fileTag, service.ProblemSetInFile},
		"unknown":     {f.admin, "Bad", tag, service.ProblemNotFound},
	} {
		if err := f.ops.Delete(f.ctx, c.who, c.mirror, []string{c.tag}); code(err) != c.code {
			t.Errorf("delete %s: %v", name, err)
		}
	}
	f.set(func(s *config.Settings) { s.Database.IgnoreSettings = true })
	if err := f.ops.Delete(f.ctx, f.admin, "x", []string{tag}); code(err) != service.ProblemSettingsIgnored {
		t.Errorf("delete with ignored settings: %v", err)
	}
}

func mustConfig(t *testing.T, f *fixture, name string) ConfigView {
	t.Helper()
	v, err := f.ops.Config(f.ctx, f.admin, name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestCurrent checks the second check of a change, under the lock, against settings that changed since the read.
func TestCurrent(t *testing.T) {
	f := newFixture(t)
	v := f.create(npm("x", nil))
	tg := target{name: "x", tag: v.ETag}
	cur := f.api.Settings()
	if _, err := tg.current(cur); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		edit func(s *config.Settings)
		code string
	}{
		"ignored": {func(s *config.Settings) { s.Database.IgnoreSettings = true }, service.ProblemSettingsIgnored},
		"removed": {func(s *config.Settings) { s.Mirrors = map[string]*config.Mirror{} }, service.ProblemNotFound},
		"in file": {func(s *config.Settings) { s.Mirrors = map[string]*config.Mirror{"x": cur.Mirrors["npm-main"]} }, service.ProblemSetInFile},
		"changed": {func(s *config.Settings) {
			m := *cur.Mirrors["x"]
			m.Upstream = "https://b.example/"
			s.Mirrors = map[string]*config.Mirror{"x": &m}
		}, service.ProblemPreconditionFailed},
	} {
		s := *cur
		c.edit(&s)
		if _, err := tg.current(&s); code(err) != c.code {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestStoreRefusesAChangedRow checks that a change whose rows another node changed since the read gets
// precondition-failed and writes nothing.
func TestStoreRefusesAChangedRow(t *testing.T) {
	f := newFixture(t)
	v := f.create(npm("x", nil))
	if _, err := f.ops.Update(f.ctx, f.admin, "x", []string{v.ETag},
		body(PatchRequest{Set: Keys{"upstream": "https://b.example/"}})); err != nil {
		t.Fatal(err)
	}
	old := Keys{"type": "npm", "upstream": "https://registry.npmjs.org/"}
	err := f.api.Change(f.ctx, func(tx *store.Agreed) error {
		return f.ops.store(f.ctx, tx, f.admin, change{kind: audit.MirrorChange, name: "x", old: old, next: old})
	})
	if code(err) != service.ProblemPreconditionFailed {
		t.Errorf("store: %v", err)
	}
}

// TestUpdateScopes: a patch of policy keys alone needs policy.write, any other key mirrors.write, and a mixed patch
// both; a key outside the allow list of policy keys counts as another key. updateMirror checks mirrors.write before
// it reads the body.
func TestUpdateScopes(t *testing.T) {
	f := newFixture(t)
	tag := f.create(npm("x", nil)).ETag
	read := false
	if _, err := f.ops.Update(f.ctx, f.policy, "x", []string{tag}, func(*PatchRequest) error {
		read = true
		return nil
	}); code(err) != service.ProblemForbidden || read {
		t.Errorf("updateMirror with policy.write: %v, body read %v", err, read)
	}
	policy := Keys{"policy.install_scripts": "block"}
	for name, c := range map[string]struct {
		who service.APICaller
		req PatchRequest
	}{
		"nothing by a reader": {f.reader, PatchRequest{}},
		"upstream":            {f.policy, PatchRequest{Set: Keys{"upstream": "https://npm.example/"}}},
		"type":                {f.policy, PatchRequest{Set: Keys{"type": "npm"}}},
		"cache":               {f.policy, PatchRequest{Set: Keys{"cache.mode": "off"}}},
		"mixed": {f.policy, PatchRequest{Set: Keys{"policy.install_scripts": "block",
			"upstream": "https://b.example/"}}},
		"the whole table":  {f.policy, PatchRequest{Null: []string{"policy"}}},
		"an unknown key":   {f.policy, PatchRequest{Set: Keys{"policy.unknown": "x"}}},
		"a secret":         {f.policy, PatchRequest{Set: policy, Secret: new(string)}},
		"policy by writer": {f.writer, PatchRequest{Set: policy}},
		"null by writer":   {f.writer, PatchRequest{Null: []string{"policy.install_scripts"}}},
	} {
		if _, err := f.ops.UpdatePolicy(f.ctx, c.who, "x", []string{tag}, c.req); code(err) != service.ProblemForbidden {
			t.Errorf("%s: %v, want forbidden", name, err)
		}
	}
	if _, err := f.ops.Update(f.ctx, f.writer, "x", []string{tag}, body(PatchRequest{Set: policy})); code(err) !=
		service.ProblemForbidden {
		t.Errorf("updateMirror of a policy key with mirrors.write alone: %v", err)
	}
	v, err := f.ops.UpdatePolicy(f.ctx, f.policy, "x", []string{tag}, PatchRequest{Set: policy})
	if err != nil || v.Policy["install_scripts"].Value != "block" {
		t.Fatalf("a policy key with policy.write: %+v %v", v.Policy, err)
	}
	if _, err := f.ops.Update(f.ctx, f.admin, "x", []string{v.ETag}, body(PatchRequest{
		Set: Keys{"policy.install_scripts": "flag", "pull_without_token": false}})); err != nil {
		t.Errorf("a mixed patch with both scopes: %v", err)
	}
}
