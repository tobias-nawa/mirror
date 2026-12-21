// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"context"
	"encoding/pem"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

func TestEffective(t *testing.T) {
	f := newFixture(t)
	f.create(npm("good", Keys{"policy.cooldown": "7d"}))
	at := time.Now()
	put := func(key, value string) {
		t.Helper()
		if err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
			return a.SetSetting(f.ctx, store.Setting{Key: key, Value: value, ChangedBy: "token:t", ChangedAt: at,
				MirrorType: "npm"})
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("mirrors.broken.type", `"npm"`)                      // no upstream
	put("mirrors.short.type", `"npm"`)                       // a cooldown below the one of the type
	put("mirrors.short.upstream", `"https://a.example/"`)    //
	put("mirrors.short.policy.cooldown", `"1d"`)             //
	put("mirrors.number.type", `1`)                          // not a type
	put("mirrors.Bad.type", `"npm"`)                         // not a name
	put("mirrors.npm-main.type", `"npm"`)                    // the file wins
	put("mirrors.npm-main.upstream", `"https://a.example/"`) //
	put("mirrors.pypi-file.cache.max_unused", `"3d"`)        // a setting of a mirror of the file, no mirror
	put("mirrors.lone", `"npm"`)                             // no key
	file, err := config.Load("mirror.toml", []byte(fileText))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Effective(f.ctx, f.st, file)
	if err != nil || !reflect.DeepEqual(leftNames(t, res.Left), []string{"broken", "number", "short"}) ||
		!reflect.DeepEqual(res.Taken, []string{"npm-main"}) {
		t.Fatalf("result %+v, %v", res, err)
	}
	s := res.Settings
	if m := s.Mirrors["good"]; m == nil || !m.Database || s.Mirrors["npm-main"].Upstream != "https://registry.npmjs.org/" ||
		file.Mirrors["good"] != nil {
		t.Errorf("mirrors %v", s.Mirrors)
	}
	checkDrop(t, f, res.Taken)
	file.Database.IgnoreSettings = true
	if res, err := Effective(f.ctx, f.st, file); res.Settings != file || res.Left != nil || err != nil {
		t.Errorf("ignored: %+v %v", res, err)
	}
	file.Database.IgnoreSettings = false
	_ = f.st.Close()
	if _, err := Effective(context.Background(), f.st, file); err == nil {
		t.Error("a closed store")
	}
	if err := Drop(context.Background(), f.st, f.log, start, []string{"npm-main"}); err == nil {
		t.Error("drop on a closed store")
	}
}

// checkDrop removes the rows of the names that the file defines, with an entry mirror.remove of the system that
// holds the old values. A second drop finds no rows and writes nothing.
func checkDrop(t *testing.T, f *fixture, taken []string) {
	t.Helper()
	before := len(f.audit(audit.MirrorRemove))
	for range 2 {
		if err := Drop(f.ctx, f.st, f.log, start, taken); err != nil {
			t.Fatal(err)
		}
	}
	e := f.audit(audit.MirrorRemove)
	if rows, _ := f.st.SettingsUnder(f.ctx, prefix("npm-main")); len(rows) != 0 || len(e) != before+1 ||
		e[0].Actor != "system" || e[0].Mirror != "npm-main" || !strings.Contains(string(e[0].Details), "https://a.example/") ||
		!strings.Contains(string(e[0].Details), "the config file defines the mirror") {
		t.Fatalf("drop: %d rows, entries %+v", len(rows), e)
	}
}

func TestDecodeValue(t *testing.T) {
	for raw, want := range map[string]any{`"a"`: "a", `true`: true, `["a","b"]`: []string{"a", "b"}, `[]`: []string{}} {
		if v, err := decodeValue(raw); err != nil || !reflect.DeepEqual(v, want) {
			t.Errorf("%s: %v %v", raw, v, err)
		}
	}
	for _, raw := range []string{`1`, `null`, `{}`, `[1]`, `x`} {
		if _, err := decodeValue(raw); err == nil {
			t.Errorf("%s decodes", raw)
		}
	}
	if _, err := fromRows("x", []store.Setting{{Key: "mirrors.y.type", Value: `"npm"`}}); err == nil {
		t.Error("a row of another mirror")
	}
	// Only the keys that a request sets load; any other row fails closed, and the error does not repeat it.
	for _, key := range []string{"upstream_secret", "upstream_ca_file", "policy.approve_own_request", "cache.x",
		"policy.cooldown.x", "types.npm.policy.cooldown", "x"} {
		_, err := fromRows("x", []store.Setting{{Key: "mirrors.x." + key, Value: `"v"`}})
		if err == nil || strings.Contains(err.Error(), key) {
			t.Errorf("%s: %v", key, err)
		}
	}
	for _, key := range []string{"upstream_ca_pem", "policy.cooldown", "cache.mode", "pull_without_token_owner"} {
		if _, err := fromRows("x", []store.Setting{{Key: "mirrors.x." + key, Value: `"v"`}}); err != nil {
			t.Errorf("%s: %v", key, err)
		}
	}
	if equal(Keys{"a": "1"}, Keys{"b": "1"}) || equal(Keys{"a": "1"}, Keys{"a": "2"}) || equal(Keys{}, Keys{"a": "1"}) {
		t.Error("equal")
	}
}

func TestKeysOf(t *testing.T) {
	type table struct {
		Cooldown *string `json:"cooldown,omitempty"`
	}
	s, yes := "7d", true
	v := struct {
		Name   string    `json:"name"`
		On     *bool     `json:"on,omitempty"`
		Hosts  []string  `json:"hosts,omitempty"`
		Policy *table    `json:"policy,omitempty"`
		Cache  *table    `json:"cache,omitempty"`
		Num    *float64  `json:"num,omitempty"`
		List   *[]string `json:"list,omitempty"`
	}{Name: "x", On: &yes, Hosts: []string{"a"}, Policy: &table{Cooldown: &s}}
	k, err := KeysOf(v, "name")
	if err != nil || !reflect.DeepEqual(k, Keys{"on": true, "hosts": []string{"a"}, "policy.cooldown": "7d"}) {
		t.Errorf("%v %v", k, err)
	}
	n := 1.0
	v.Num = &n
	if _, err := KeysOf(v); err == nil {
		t.Error("a number")
	}
	if _, err := KeysOf(map[string]any{"policy": map[string]any{"x": 1}}); err == nil {
		t.Error("a number in a table")
	}
	if _, err := KeysOf([]string{}); err == nil {
		t.Error("no object")
	}
	if _, err := KeysOf(make(chan int)); err == nil {
		t.Error("no JSON")
	}
}

func TestList(t *testing.T) {
	f := newFixture(t)
	f.create(CreateRequest{Name: "a-go", Keys: Keys{"type": "go", "upstream": "https://proxy.golang.org/"}})
	f.create(npm("z-npm", nil))
	for _, c := range []struct {
		q    map[string]string
		want string
	}{
		{nil, "a-go npm-main z-npm"},
		{map[string]string{"sort": "-name"}, "z-npm npm-main a-go"},
		{map[string]string{"sort": "type"}, "a-go npm-main z-npm"},
		{map[string]string{"type": "npm", "sort": "-type"}, "z-npm npm-main"},
		{map[string]string{"limit": "1"}, "a-go"},
	} {
		p, err := f.ops.List(f.ctx, f.reader, query(c.q))
		var names []string
		for _, v := range p.Items {
			names = append(names, v.Name)
		}
		if err != nil || strings.Join(names, " ") != c.want {
			t.Errorf("%v: %v %v", c.q, names, err)
		}
	}
	for _, q := range []map[string]string{{"type": "x"}, {"sort": "x"}, {"limit": "x"}} {
		if _, err := f.ops.List(f.ctx, f.reader, query(q)); code(err) != service.ProblemInvalidRequest {
			t.Errorf("%v: %v", q, err)
		}
	}
	if _, err := f.ops.List(f.ctx, f.writer, query(nil)); code(err) != service.ProblemForbidden {
		t.Errorf("scope: %v", err)
	}
	if _, err := f.ops.Get(f.ctx, f.writer, "a-go"); code(err) != service.ProblemForbidden {
		t.Errorf("get scope: %v", err)
	}
	if _, err := f.ops.Config(f.ctx, f.reader, "nobody"); code(err) != service.ProblemNotFound {
		t.Errorf("config: %v", err)
	}
	if _, err := f.ops.Config(f.ctx, f.writer, "a-go"); err != nil {
		t.Errorf("config with mirrors.write: %v", err)
	}
}

func query(m map[string]string) service.Query {
	v := url.Values{}
	for k, x := range m {
		v.Set(k, x)
	}
	q, err := service.ParseQuery(v.Encode(), ListParams...)
	if err != nil {
		panic(err)
	}
	return q
}

// TestConfigOfTheFile checks the sources and levels of the keys of a mirror of the file.
func TestConfigOfTheFile(t *testing.T) {
	f := newFixture(t)
	v, err := f.ops.Config(f.ctx, f.reader, "npm-main")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]EffectiveValue{
		"cooldown":         {"5d", sourceFile, levelType},
		"install_scripts":  {"block", sourceFile, levelMirror},
		"dry_run":          {false, sourceDefault, levelGlobal},
		"external_sources": {"block", sourceDefault, levelGlobal},
	}
	for key, w := range want {
		if got := v.Policy[key]; !reflect.DeepEqual(got, w) {
			t.Errorf("%s: %+v, want %+v", key, got, w)
		}
	}
	if !strings.Contains(strings.Join(v.FromFile, " "), "upstream") {
		t.Errorf("from_file %v", v.FromFile)
	}
	g, err := f.ops.Get(f.ctx, f.reader, "npm-main")
	if err != nil || g.Policy.Cooldown != "5d" {
		t.Errorf("get %+v %v", g, err)
	}
}

func TestLevels(t *testing.T) {
	f := newFixture(t)
	f.create(CreateRequest{Name: "o", Keys: Keys{"type": "go", "upstream": "https://proxy.golang.org/",
		"policy.dry_run": true, "policy.reason": "trial", "policy.dry_run_until": "never", "policy.dry_run_until_reason": "r",
		"policy.dry_run_until_owner": "o"}})
	v := mustConfig(t, f, "o")
	if v.Policy["dry_run"].Value != true || v.Policy["dry_run_until"].Value != "never" ||
		v.Policy["install_scripts"].Source != "" {
		t.Errorf("policy %+v", v.Policy)
	}
	f.create(CreateRequest{Name: "c", Keys: Keys{"type": "cargo", "upstream": "https://index.crates.io/",
		"policy.external_sources": "allow", "policy.external_sources_reason": "r",
		"policy.external_sources_owner": "o", "cache.max_artifact_size": "1GiB"}})
	v = mustConfig(t, f, "c")
	if got := v.Policy["external_sources"]; got.Value != "allow" || got.Source != sourceDatabase {
		t.Errorf("external_sources %+v", got)
	}
	if got := v.Cache["max_artifact_size"]; got.Value != "1GiB" || got.Source != sourceDatabase {
		t.Errorf("max_artifact_size %+v", got)
	}
	m := &config.Mirror{Type: "oci"}
	if l := levelsOf(f.api.Settings(), "x", m); l.hasCooldown() {
		t.Error("oci has a cooldown")
	}
}

func TestCheckCA(t *testing.T) {
	f := newFixture(t)
	ca := string(f.api.CACertificatePEM())
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}))
	bad := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}}))
	header := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"a": "b"},
		Bytes: []byte{1}}))
	for name, c := range map[string]struct {
		pem string
		ok  bool
	}{
		"one":         {ca, true},
		"two":         {ca + "\n" + ca, true},
		"ten":         {strings.Repeat(ca, 10), true},
		"eleven":      {strings.Repeat(ca, 11), false},
		"private key": {ca + key, false},
		"text before": {"hello\n" + ca, false},
		"text after":  {ca + "bye", false},
		"no parse":    {bad, false},
		"header":      {header, false},
		"empty":       {"", false},
		"cut":         {"-----BEGIN CERTIFICATE-----\nMA==\n", false},
		"too large":   {strings.Repeat(" ", maxCAPEM+1), false},
	} {
		err := checkCA(Keys{"upstream_ca_pem": c.pem, "upstream_private_host": "h"})
		if (err == nil) != c.ok || err != nil && pointer(err) != "/upstream_ca_pem" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTomlString(t *testing.T) {
	for in, want := range map[string]string{`a"b\c`: `"a\"b\\c"`, "a\nb": `"a\u000Ab"`, "\U000E0001": `"\U000E0001"`,
		"a b": `"a b"`} {
		if got := tomlString(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

// TestLoadPointsAtTheMember checks that a finding of the config file names the member of the request.
func TestLoadPointsAtTheMember(t *testing.T) {
	cur, err := config.Load("mirror.toml", []byte(fileText))
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]Keys{
		"/cache/mode":           {"type": "npm", "upstream": "https://a.example/", "cache.mode": "x"},
		"/upstream_file_hosts":  {"type": "npm", "upstream": "https://a.example/", "upstream_file_hosts": []string{"a"}},
		"/policy/dry_run_until": {"type": "npm", "upstream": "https://a.example/", "policy.dry_run_until": "x"},
	} {
		if _, err := load(cur, "x", want); pointer(err) != k {
			t.Errorf("%s: %v at %q", k, err, pointer(err))
		}
	}
}

func TestUpstreamState(t *testing.T) {
	f := newFixture(t)
	at := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		fetch *service.UpstreamFetch
		want  UpstreamState
	}{
		{nil, UpstreamState{State: stateNoRequest}},
		{&service.UpstreamFetch{OK: true, Last: at}, UpstreamState{State: stateOK, LastFetchAt: "2026-12-21T09:00:00Z"}},
		{&service.UpstreamFetch{Last: at, Since: at.Add(time.Minute)}, UpstreamState{State: stateUnavailable,
			LastFetchAt: "2026-12-21T09:00:00Z", Since: "2026-12-21T09:01:00Z"}},
		{&service.UpstreamFetch{Since: at}, UpstreamState{State: stateUnavailable, Since: "2026-12-21T09:00:00Z"}},
	} {
		delete(f.fetches, "npm-main")
		if c.fetch != nil {
			f.fetches["npm-main"] = *c.fetch
		}
		v, err := f.ops.Get(f.ctx, f.reader, "npm-main")
		if err != nil || v.UpstreamState != c.want {
			t.Errorf("%+v: %+v %v", c.fetch, v.UpstreamState, err)
		}
	}
}

// TestLoadComparesTheCacheInForce: a mirror whose max_artifact_size is larger than the max_size in force is
// refused, as the file refuses it.
func TestLoadComparesTheCacheInForce(t *testing.T) {
	cur, err := config.Load("mirror.toml", []byte(fileText+"\n[cache]\nmax_size = \"1GiB\"\nmax_artifact_size = \"512MiB\"\n"+
		"\n[types.go.cache]\nmax_artifact_size = \"256MiB\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	k := Keys{"type": "npm", "upstream": "https://a.example/", "cache.max_artifact_size": "2GiB"}
	if _, err := load(cur, "x", k); pointer(err) != "/cache/max_artifact_size" {
		t.Errorf("larger than max_size: %v at %q", err, pointer(err))
	}
	k["cache.max_artifact_size"] = "768MiB"
	if _, err := load(cur, "x", k); err != nil {
		t.Errorf("within max_size: %v", err)
	}
}

// namespaceFile has the private namespace @acme/* of npm, which the mirror npm-main of the file serves.
const namespaceFile = `version = 1

[types.npm]
private_namespaces = ["@acme/*"]

[mirrors.npm-main]
type = "npm"
upstream = "https://npm.internal.example/"
upstream_private_host = "npm.internal.example"
upstream_private_host_reason = "lab"
upstream_private_host_owner = "bob"

[mirrors.npm-main.policy]
serve_private_namespaces = ["@acme/*"]
serve_private_namespaces_reason = "internal packages"
serve_private_namespaces_owner = "bob"
`

// TestOneMirrorPerNamespace: no mirror of the API serves a private namespace that another mirror serves, from the
// file or the API, at a change and at the start.
func TestOneMirrorPerNamespace(t *testing.T) {
	cur, err := config.Load("mirror.toml", []byte(namespaceFile))
	if err != nil {
		t.Fatal(err)
	}
	k := Keys{"type": "npm", "upstream": "https://b.internal.example/", "upstream_private_host": "b.internal.example",
		"upstream_private_host_reason": "lab", "upstream_private_host_owner": "bob",
		"policy.serve_private_namespaces": []string{"@acme/*"}, "policy.serve_private_namespaces_reason": "r",
		"policy.serve_private_namespaces_owner": "o"}
	if _, err := checked(cur, "b", k); pointer(err) != "/policy/serve_private_namespaces" ||
		!strings.Contains(err.Error(), "npm-main") {
		t.Errorf("against the file: %v", err)
	}
	// Two mirrors of the API.
	free := withMirrors(cur)
	delete(free.Mirrors, "npm-main")
	m, err := checked(free, "b", k)
	if err != nil {
		t.Fatal(err)
	}
	free.Mirrors["b"] = m
	if _, err := checked(free, "c", k); pointer(err) != "/policy/serve_private_namespaces" {
		t.Errorf("against the API: %v", err)
	}
	// The same mirror keeps its namespace on a change.
	if _, err := checked(free, "b", k); err != nil {
		t.Errorf("a change of b: %v", err)
	}
	checkNamespaceAtStart(t, cur, k)
}

// checkNamespaceAtStart: at the start, a mirror of the database whose namespace another mirror serves is left out
// with the reason.
func checkNamespaceAtStart(t *testing.T, cur *config.Settings, k Keys) {
	t.Helper()
	f := newFixture(t)
	for _, name := range []string{"b", "c"} {
		rows := k.rows(name, "token:t", start)
		if err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
			for _, r := range rows {
				if err := a.SetSetting(f.ctx, r); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Effective(f.ctx, f.st, cur)
	if err != nil || len(res.Left) != 2 || !strings.Contains(res.Left[0].Reason, "serves too") {
		t.Fatalf("start: %+v %v", res.Left, err)
	}
	file := withMirrors(cur)
	delete(file.Mirrors, "npm-main")
	res, err = Effective(f.ctx, f.st, file)
	if err != nil || len(res.Left) != 1 || res.Left[0].Name != "c" || res.Settings.Mirrors["b"] == nil {
		t.Fatalf("start without the file mirror: %+v %v", res.Left, err)
	}
}

// leftNames returns the names of the mirrors left out, and checks that each has a reason without a value.
func leftNames(t *testing.T, left []Left) []string {
	t.Helper()
	var out []string
	for _, l := range left {
		out = append(out, l.Name)
		if l.Reason == "" || strings.Contains(l.Reason, "https://") {
			t.Errorf("reason of %s: %q", l.Name, l.Reason)
		}
	}
	return out
}

// TestJoin: a change of the settings keeps the mirrors of the database in force with the change of their rows, and
// refuses a change that would stop serving one of them.
func TestJoin(t *testing.T) {
	f := newFixture(t)
	f.create(npm("good", nil))
	old := f.api.Settings()
	file, err := config.Load("mirror.toml", []byte(fileText))
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]string{"mirrors.good.type": `"npm"`, "mirrors.good.upstream": `"https://a.example/"`,
		"mirrors.good.policy.cooldown": `"30d"`}
	next, err := Join(old, file, rows)
	if m := next.Mirrors["good"]; err != nil || m == nil || !m.Database || file.Mirrors["good"] != nil {
		t.Fatalf("join: %v %v", next.Mirrors, err)
	}
	rows["mirrors.good.policy.cooldown"] = `"1d"`
	if _, err := Join(old, file, rows); code(err) != service.ProblemInvalidRequest ||
		!strings.Contains(err.Error(), "good") {
		t.Errorf("a cooldown below the one of the type: %v", err)
	}
	// A mirror that was not in force stays out, as at a reload.
	rows["mirrors.good.policy.cooldown"] = `"30d"`
	rows["mirrors.other.type"] = `"npm"`
	if next, err := Join(old, file, rows); err != nil || next.Mirrors["other"] != nil {
		t.Errorf("a mirror not in force: %v", err)
	}
	file.Database.IgnoreSettings = true
	if next, err := Join(old, file, rows); next != file || err != nil {
		t.Errorf("ignored: %v", err)
	}
}
