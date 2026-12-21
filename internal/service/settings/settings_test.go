// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package settings

import (
	"errors"
	"maps"
	"reflect"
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
}

// TestUpdateRemoves: null removes a setting of the database, and the default is in force again.
func TestUpdateRemoves(t *testing.T) {
	f := newFixture(t)
	if _, err := f.patch(f.policy, `{"feed.max_age":"12h"}`); err != nil {
		t.Fatal(err)
	}
	// Back to the default of 24 hours is a longer age, so it needs a reason (decision 0076).
	if _, err := f.patch(f.policy, `{"feed.max_age":null,"update.check":null,"policy.reason":"the default"}`); err != nil {
		t.Fatal(err)
	}
	if rows, _ := f.st.Settings(f.ctx); len(rows) != 1 || rows[0].Key != "policy.reason" ||
		f.api.Settings().Feed.MaxAge != 24*time.Hour {
		t.Errorf("after the removal: %+v", rows)
	}
}

// TestUpdateScopes: a key of a cache table takes cache.write, and another key of a mirror mirrors.write.
func TestUpdateScopes(t *testing.T) {
	f := newFixture(t)
	if _, err := f.patch(f.cache, `{"mirrors.pypi-main.cache.max_unused":"30d"}`); err != nil {
		t.Errorf("a cache key with cache.write: %v", err)
	}
	if _, err := f.patch(f.mirrors, `{"mirrors.npm-main.upstream_file_hosts":["files.example"],`+
		`"mirrors.npm-main.upstream_file_hosts_reason":"the files host","mirrors.npm-main.upstream_file_hosts_owner":"alice"}`); err != nil {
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

// TestUpdateReasonText: a reason that is null or empty does not count, for a policy key that relaxes, for a longer
// feed.max_age, and for a key that opens a strict default.
func TestUpdateReasonText(t *testing.T) {
	f := newFixture(t)
	const pkg = `mirrors.npm-main.packages.left-pad.policy.`
	for _, c := range []struct {
		body, want string
	}{
		{`{"mirrors.pypi-main.policy.cooldown":"1d","mirrors.pypi-main.policy.reason":null}`,
			service.ProblemInvalidRequest},
		{`{"mirrors.npm-main.policy.install_scripts":"flag","mirrors.npm-main.policy.reason":""}`,
			service.ProblemInvalidRequest},
		{`{"mirrors.npm-main.policy.install_scripts":"flag","mirrors.npm-main.policy.reason":" "}`,
			service.ProblemInvalidRequest},
		{`{"policy.exemption_max_lifetime":"60d","policy.reason":""}`, service.ProblemInvalidRequest},
		{`{"` + pkg + `cooldown":"1d","` + pkg + `reason":""}`, service.ProblemInvalidRequest},
		{`{"feed.max_age":"48h"}`, service.ProblemInvalidRequest},
		{`{"feed.max_age":"48h","policy.reason":null}`, service.ProblemInvalidRequest},
		{`{"mirrors.pypi-main.pull_without_token":true,"mirrors.pypi-main.pull_without_token_reason":"",` +
			`"mirrors.pypi-main.pull_without_token_owner":"alice"}`, service.ProblemInvalidRequest},
		{`{"feed.max_age":"12h"}`, ""},
		{`{"feed.max_age":"48h","policy.reason":"a feed outage"}`, ""},
		{`{"mirrors.npm-main.policy.install_scripts":"flag","mirrors.npm-main.policy.reason":"a build"}`, ""},
		{`{"policy.exemption_max_lifetime":"60d","policy.reason":"a long review"}`, ""},
		{`{"` + pkg + `cooldown":"1d","` + pkg + `reason":"a fix"}`, ""},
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
		removed, err := f.ops.store(f.ctx, tx, f.all, change{key: k}, "", "")
		if removed != "" {
			t.Errorf("removed %q", removed)
		}
		return err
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

// TestUpdateTextRefused: a string or a list entry that the audit log refuses gets invalid-request with the pointer
// of its member, and nothing changes.
func TestUpdateTextRefused(t *testing.T) {
	f := newFixture(t)
	token := "mirror_" + "api_" + strings.Repeat("a", 20)
	for _, c := range []struct{ body, ptr string }{
		{`{"feed.max_age":"1h\u0007"}`, "/feed.max_age"},
		{`{"mirrors.pypi-main.policy.cooldown":"1d","mirrors.pypi-main.policy.reason":"a\u202efix"}`,
			"/mirrors.pypi-main.policy.reason"},
		{`{"mirrors.pypi-main.upstream_file_hosts":["` + token + `"]}`, "/mirrors.pypi-main.upstream_file_hosts"},
		{`{"mirrors.pypi-main.policy.reason":"` + strings.Repeat("r", 4097) + `"}`, "/mirrors.pypi-main.policy.reason"},
	} {
		_, err := f.patch(f.all, c.body)
		p := service.AsProblem(err)
		if p.Code != service.ProblemInvalidRequest || len(p.Errors) != 1 || p.Errors[0].Pointer != c.ptr ||
			strings.Contains(p.Error(), token) {
			t.Errorf("%.60s: %+v", c.body, p)
		}
	}
	if rows, _ := f.st.Settings(f.ctx); len(rows) != 0 {
		t.Errorf("a refused change stored %+v", rows)
	}
}

// TestUpdateOpensDefault: a change that opens a strict default writes the entry that a reload writes for it, with
// the key, the value, the owner, and the reason, in the transaction of the change.
func TestUpdateOpensDefault(t *testing.T) {
	f := newFixture(t)
	if _, err := f.patch(f.all, `{"mirrors.pypi-main.pull_without_token":true,`+
		`"mirrors.pypi-main.pull_without_token_reason":"ci runners","mirrors.pypi-main.pull_without_token_owner":"alice"}`); err != nil {
		t.Fatal(err)
	}
	// The newest entry is the raise of the alert; the one before it is the entry of the opened setting.
	rows, err := f.st.AuditEntries(f.ctx, store.AuditFilter{}, store.AuditPage{Limit: 2})
	if err != nil || len(rows) != 2 || rows[0].Kind != "alert.raise" {
		t.Fatalf("entries %+v, %v", rows, err)
	}
	e := rows[1]
	d := string(e.Details)
	if e.Kind != "setting.change" || e.Mirror != "pypi-main" || e.Reason != "ci runners" ||
		!strings.Contains(d, `"mirrors.pypi-main.pull_without_token"`) || !strings.Contains(d, `"alice"`) {
		t.Errorf("entry %s %s %q %s", e.Kind, e.Mirror, e.Reason, d)
	}
	active, _, err := f.alerts.Active(f.ctx, 10)
	if err != nil || len(active) != 1 || active[0].Kind != service.AlertDefaultOpened || active[0].EntrySeq != e.Seq {
		t.Errorf("active alerts %+v, %v", active, err)
	}
}

// TestUpdateRemovesUnderIgnore: with database.ignore_settings, a member with null removes a row of the database,
// also one of a mirror that is not in force, so a row that stops the start can go; a value is still refused.
func TestUpdateRemovesUnderIgnore(t *testing.T) {
	text := testFile + "\n[database]\nignore_settings = true\n"
	f := newFixtureWith(t, text, &applier{file: text})
	err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
		for k, typ := range map[string]string{"feed.max_age": "", "mirrors.gone.cache.max_unused": "npm"} {
			if err := a.SetSetting(f.ctx, store.Setting{Key: k, Value: `"1h`, ChangedBy: "token:x",
				ChangedAt: now, MirrorType: typ}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.patch(f.cache, `{"feed.max_age":null}`); code(err) != service.ProblemForbidden {
		t.Errorf("a removal without the scope of its table: %v", err)
	}
	if _, err := f.patch(f.all, `{"feed.max_age":null,"mirrors.gone.cache.max_unused":null}`); err != nil {
		t.Fatal(err)
	}
	if rows, _ := f.st.Settings(f.ctx); len(rows) != 0 {
		t.Errorf("rows left: %+v", rows)
	}
	if e := f.lastAudit(); e.Kind != "setting.change" || !strings.Contains(string(e.Details),
		`"mirrors.gone.cache.max_unused"`) || !strings.Contains(string(e.Details), `"feed.max_age"`) {
		t.Errorf("entry %s %s", e.Kind, e.Details)
	}
	if _, err := f.patch(f.all, `{"feed.max_age":"1h","update.check":null}`); code(err) != service.ProblemSettingsIgnored {
		t.Errorf("a value with ignore_settings: %v", err)
	}
}

// TestUpdateKeepsTheMirrorType: a setting of a mirror is stored with the package type of the mirror.
func TestUpdateKeepsTheMirrorType(t *testing.T) {
	f := newFixture(t)
	if _, err := f.patch(f.cache, `{"mirrors.pypi-main.cache.max_unused":"30d","cache.max_unused":"60d"}`); err != nil {
		t.Fatal(err)
	}
	rows, err := f.st.Settings(f.ctx)
	if err != nil || len(rows) != 2 || rows[0].MirrorType != "" || rows[1].MirrorType != "pypi" {
		t.Errorf("rows %+v, %v", rows, err)
	}
}

// TestUpdateChangesNothing: a patch that leaves every value as it is, such as install_scripts "flag" while that row
// holds flag, or a removal of a value that is not stored, answers invalid-request and writes no row and no audit
// log entry.
func TestUpdateChangesNothing(t *testing.T) {
	f := newFixture(t)
	if _, err := f.patch(f.all, `{"mirrors.npm-main.policy.install_scripts":"flag",`+
		`"mirrors.npm-main.policy.reason":"scripts are flagged","feed.max_age":"12h"}`); err != nil {
		t.Fatal(err)
	}
	rows, err := f.st.Settings(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	before := f.lastAudit()
	for _, body := range []string{
		`{"mirrors.npm-main.policy.install_scripts":"flag"}`,
		`{"feed.max_age":"12h","update.check":null}`,
		`{"update.check":null}`,
	} {
		if _, err := f.patch(f.all, body); code(err) != service.ProblemInvalidRequest ||
			!strings.Contains(err.Error(), "changes nothing") {
			t.Errorf("%s: %v", body, err)
		}
	}
	if after, err := f.st.Settings(f.ctx); err != nil || !reflect.DeepEqual(after, rows) {
		t.Errorf("rows %+v, %v; want %+v", after, err, rows)
	}
	if e := f.lastAudit(); e.Seq != before.Seq {
		t.Errorf("an entry was written: %s %s", e.Kind, e.Details)
	}
}

// TestUpdateRefusesAMirrorOfTheDatabase: the keys of a mirror added through the API are its rows, which only
// updateMirror changes.
func TestUpdateRefusesAMirrorOfTheDatabase(t *testing.T) {
	f := newFixture(t)
	s := *f.api.Settings()
	s.Mirrors = maps.Clone(s.Mirrors)
	s.Mirrors["api"] = &config.Mirror{Type: "npm", Upstream: "https://registry.example/", Database: true}
	commit, err := f.api.PrepareReload(&s)
	if err != nil {
		t.Fatal(err)
	}
	commit()
	_, err = f.patch(f.cache, `{"mirrors.api.cache.max_unused":"30d"}`)
	if code(err) != service.ProblemInvalidRequest || !strings.Contains(err.Error(), "updateMirror") {
		t.Errorf("a key of a mirror of the database: %v", err)
	}
}
