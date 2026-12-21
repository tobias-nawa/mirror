// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package settings

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

func TestList(t *testing.T) {
	f := newFixture(t)
	v, err := f.ops.List(f.read, service.Query{})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]Setting{
		"policy.cooldown": {Value: "7d", Source: SourceFile, Kind: config.KindAgreed, Class: config.ClassLive},
		"feed.max_age": {Value: "24h", Source: SourceDefault, Kind: config.KindAgreed, Class: config.ClassLive,
			Writable: true},
		"storage.dir": {Value: pathValue, Source: SourceDefault, Kind: config.KindNode,
			Class: config.ClassRestart},
		"oidc.issuer": {Value: nil, Source: SourceDefault, Kind: config.KindAgreed, Class: config.ClassLive},
	} {
		got, ok := v.Settings[path]
		if !ok || got.Source != want.Source || got.Kind != want.Kind || got.Class != want.Class ||
			got.Writable != want.Writable || path != "feed.max_age" && got.Value != want.Value {
			t.Errorf("%s: %+v, want %+v", path, got, want)
		}
	}
	if _, ok := v.Settings["types.npm.private_namespaces"]; ok {
		t.Error("a list that is merged by entry is in the settings")
	}
	if v.ETag != f.etag() {
		t.Errorf("ETag %s", v.ETag)
	}
}

func TestListFilters(t *testing.T) {
	f := newFixture(t)
	q, err := service.ParseQuery("prefix=policy.&source=file", ListParams...)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := f.ops.List(f.read, q); err != nil || len(v.Settings) == 0 || v.ETag != f.etag() {
		t.Errorf("filtered: %+v, %v", v, err)
	} else {
		for path, s := range v.Settings {
			if !strings.HasPrefix(path, "policy.") || s.Source != SourceFile {
				t.Errorf("filtered: %s %+v", path, s)
			}
		}
	}
	for _, raw := range []string{"source=x", "prefix=" + strings.Repeat("a", 301)} {
		q, _ := service.ParseQuery(raw, ListParams...)
		if _, err := f.ops.List(f.read, q); code(err) != service.ProblemInvalidRequest {
			t.Errorf("%s: %v", raw, err)
		}
	}
	if _, err := f.ops.List(f.policy, service.Query{}); code(err) != service.ProblemForbidden {
		t.Errorf("without settings.read: %v", err)
	}
}

func TestUpdate(t *testing.T) {
	f := newFixture(t)
	before := f.etag()
	v, err := f.patch(f.policy, `{"feed.max_age":"12h"}`)
	if err != nil {
		t.Fatal(err)
	}
	got := v.Settings["feed.max_age"]
	if got.Value != "12h" || got.Source != SourceDatabase || !got.Writable || v.ETag == before ||
		f.api.Settings().Feed.MaxAge != 12*time.Hour {
		t.Errorf("after the change: %+v", got)
	}
	e := f.lastAudit()
	if e.Kind != "setting.change" || !strings.Contains(string(e.Details), "feed.max_age") {
		t.Errorf("audit %s %s", e.Kind, e.Details)
	}
	rows, err := f.st.Settings(f.ctx)
	if err != nil || len(rows) != 1 || rows[0].Value != `"12h"` {
		t.Errorf("stored %+v, %v", rows, err)
	}
	if _, err := f.patch(f.policy, `{"feed.max_age":null,"update.check":null}`); err != nil {
		t.Fatal(err)
	}
	if rows, _ := f.st.Settings(f.ctx); len(rows) != 0 || f.api.Settings().Feed.MaxAge != 24*time.Hour {
		t.Errorf("after the removal: %+v", rows)
	}
}

// TestUpdateScopes: a key of a cache table takes cache.write, and another key of a mirror mirrors.write.
func TestUpdateScopes(t *testing.T) {
	f := newFixture(t)
	if _, err := f.patch(f.cache, `{"mirrors.pypi-main.cache.max_unused":"30d"}`); err != nil {
		t.Errorf("a cache key with cache.write: %v", err)
	}
	if _, err := f.patch(f.mirrors, `{"mirrors.npm-main.upstream_auth":"none"}`); err != nil {
		t.Errorf("a mirror key with mirrors.write: %v", err)
	}
}

// TestUpdateReasons: a change that relaxes a policy level needs its reason, and a key that opens a strict default
// its own reason and owner, in the same request.
func TestUpdateReasons(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct {
		body, want string
	}{
		{`{"mirrors.pypi-main.policy.cooldown":"1d"}`, service.ProblemInvalidRequest},
		{`{"mirrors.pypi-main.policy.cooldown":"1d","mirrors.pypi-main.policy.reason":"a fix"}`, ""},
		{`{"mirrors.pypi-main.policy.cooldown":"30d"}`, ""},
		{`{"mirrors.pypi-main.policy.cooldown":null}`, service.ProblemInvalidRequest},
		{`{"mirrors.pypi-main.policy.dry_run":true}`, service.ProblemInvalidRequest},
		{`{"mirrors.pypi-main.policy.dry_run":false}`, ""},
		{`{"mirrors.pypi-main.pull_without_token":true}`, service.ProblemInvalidRequest},
		{`{"mirrors.pypi-main.pull_without_token":true,"mirrors.pypi-main.pull_without_token_reason":"ci",` +
			`"mirrors.pypi-main.pull_without_token_owner":"alice"}`, ""},
	} {
		if _, err := f.patch(f.all, c.body); code(err) != c.want {
			t.Errorf("%s: %v, want %q", c.body, err, c.want)
		}
	}
}

func TestRelaxes(t *testing.T) {
	week, day := 7*24*time.Hour, 24*time.Hour
	on, off := true, false
	for _, c := range []struct {
		old, next *config.Policy
		name      string
		want      bool
	}{
		{&config.Policy{Cooldown: &day}, &config.Policy{Cooldown: &week}, "cooldown", false},
		{&config.Policy{Cooldown: &week}, &config.Policy{Cooldown: &day}, "cooldown", true},
		{nil, &config.Policy{Cooldown: &week}, "cooldown", true},
		{&config.Policy{}, nil, "cooldown", true},
		{&config.Policy{}, &config.Policy{DryRun: &on}, "dry_run", true},
		{&config.Policy{}, &config.Policy{DryRun: &off}, "dry_run", false},
		{&config.Policy{}, &config.Policy{InstallScripts: "block"}, "install_scripts", false},
		{&config.Policy{}, &config.Policy{InstallScripts: "allow"}, "install_scripts", true},
		{&config.Policy{}, &config.Policy{}, "reason", false},
		{&config.Policy{}, &config.Policy{}, "dry_run_until_owner", false},
		{&config.Policy{}, &config.Policy{}, "exemption_max_lifetime", true},
	} {
		if got := relaxes(c.old, c.next, c.name); got != c.want {
			t.Errorf("%s %+v -> %+v: %v", c.name, c.old, c.next, got)
		}
	}
}

func TestUpdateRefused(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct {
		who  service.APICaller
		body string
		want string
	}{
		{f.all, `{"policy.nothing":"1"}`, service.ProblemInvalidRequest},
		{f.all, `{"storage.dir":"x"}`, service.ProblemStartSetting},
		{f.all, `{"types.npm.private_namespaces":["@a/*"]}`, service.ProblemInvalidRequest},
		{f.all, `{"mirrors.npm-main.upstream_ca_file":"/x"}`, service.ProblemInvalidRequest},
		{f.all, `{"mirrors.npm-main.upstream_secret":"env:X"}`, service.ProblemSecretReference},
		{f.all, `{"mirrors.npm-main.upstream_secret":"s3cret"}`, service.ProblemInvalidRequest},
		{f.all, `{"oidc.issuer":"https://id.example/"}`, service.ProblemForbidden},
		{f.policy, `{"mirrors.npm-main.cache.max_unused":"3d"}`, service.ProblemForbidden},
		{f.all, `{"policy.cooldown":"8d"}`, service.ProblemSetInFile},
		{f.all, `{"mirrors.gone.policy.cooldown":"8d"}`, service.ProblemInvalidRequest},
		{f.all, `{"feed.max_age":12}`, service.ProblemInvalidRequest},
		{f.all, `{"feed.max_age":"soon"}`, service.ProblemInvalidRequest},
		{f.all, `{"mirrors.pypi-main.cache.mode":"off"}`, service.ProblemPinned},
		{f.all, `{"a":`, service.ProblemInvalidRequest},
		{f.read, `{"feed.max_age":"1h"}`, service.ProblemForbidden},
	} {
		if _, err := f.patch(c.who, c.body); code(err) != c.want {
			t.Errorf("%s: %v, want %s", c.body, err, c.want)
		}
	}
	read := func() ([]byte, error) { return []byte(`{"feed.max_age":"1h"}`), nil }
	if _, err := f.ops.Update(f.ctx, f.all, nil, read); code(err) != service.ProblemPreconditionRequired {
		t.Errorf("without If-Match: %v", err)
	}
	if _, err := f.ops.Update(f.ctx, f.all, []string{`"stale"`}, read); code(err) !=
		service.ProblemPreconditionFailed {
		t.Errorf("a stale If-Match: %v", err)
	}
	errBody := errors.New("body")
	if _, err := f.ops.Update(f.ctx, f.all, nil, func() ([]byte, error) { return nil, errBody }); !errors.Is(err,
		errBody) {
		t.Errorf("a body that cannot be read: %v", err)
	}
	if rows, _ := f.st.Settings(f.ctx); len(rows) != 0 {
		t.Errorf("a refused change stored %+v", rows)
	}
}

func TestUpdateIgnored(t *testing.T) {
	text := testFile + "\n[database]\nignore_settings = true\n"
	f := newFixtureWith(t, text, &applier{file: text})
	if _, err := f.patch(f.all, `{"feed.max_age":"1h"}`); code(err) != service.ProblemSettingsIgnored {
		t.Errorf("update: %v", err)
	}
	if v, _ := f.ops.List(f.read, service.Query{}); v.Settings["feed.max_age"].Writable {
		t.Error("a key is writable with ignore_settings")
	}
	if _, err := f.ops.CreateNamespace(f.ctx, f.all, nsBody("npm", "@a/*")); code(err) !=
		service.ProblemSettingsIgnored {
		t.Errorf("create a namespace: %v", err)
	}
	if err := f.ops.DeleteNamespace(f.ctx, f.all, "1", []string{`"x"`}); code(err) != service.ProblemSettingsIgnored {
		t.Errorf("delete a namespace: %v", err)
	}
}

func TestApplyFails(t *testing.T) {
	f := newFixtureWith(t, testFile, nil)
	if _, err := f.patch(f.all, `{"feed.max_age":"1h"}`); code(err) != service.ProblemInternal {
		t.Errorf("without an applier: %v", err)
	}
	f = newFixture(t)
	for _, c := range []struct {
		err  error
		want string
	}{
		{errors.New("disk"), service.ProblemInternal},
		{&service.Refused{Msg: "no"}, service.ProblemInvalidRequest},
		{&config.Error{File: "/etc/mirror.toml", Msg: "no"}, service.ProblemInvalidRequest},
	} {
		f.ap.err = c.err
		_, err := f.patch(f.all, `{"feed.max_age":"1h"}`)
		if code(err) != c.want || strings.Contains(err.Error(), "/etc") {
			t.Errorf("%v: %v, want %s", c.err, err, c.want)
		}
	}
}

func TestUpdateReadFails(t *testing.T) {
	f := newFixture(t)
	_ = f.st.Close()
	if _, err := f.patch(f.all, `{"feed.max_age":"1h"}`); code(err) != service.ProblemInternal {
		t.Errorf("update: %v", err)
	}
}

func TestStoreRemovalNoRow(t *testing.T) {
	f := newFixture(t)
	k, _ := config.ParseKey("feed.max_age")
	err := f.st.WriteAgreed(f.ctx, func(tx *store.Agreed) error {
		return f.ops.store(f.ctx, tx, f.all, change{key: k}, "")
	})
	if err != nil {
		t.Errorf("a removal of a key the database does not hold: %v", err)
	}
}

func TestPointerOf(t *testing.T) {
	for path, want := range map[string]string{
		"policy.cooldown": "/policy.cooldown",
		`mirrors.npm-main.packages."@a/b".policy.cooldown`: "",
	} {
		k, err := config.ParseKey(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := pointerOf(k); got != want {
			t.Errorf("%s: %q", path, got)
		}
	}
}
