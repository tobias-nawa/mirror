// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseKey(t *testing.T) {
	for _, c := range []struct {
		path        string
		typ         KeyType
		kind, class string
		table       string
	}{
		{"policy.cooldown", TypeString, KindAgreed, ClassLive, "policy"},
		{"types.npm.policy.install_scripts", TypeString, KindAgreed, ClassLive, "policy"},
		{`mirrors.npmjs.packages."@acme/x".policy.cooldown`, TypeString, KindAgreed, ClassLive, "policy"},
		{"mirrors.npmjs.cache.mode", TypeString, KindAgreed, ClassLive, "cache"},
		{"mirrors.npmjs.pull_without_token", TypeBool, KindAgreed, ClassLive, "mirror"},
		{"mirrors.npmjs.upstream_file_hosts", TypeList, KindAgreed, ClassLive, "mirror"},
		{"mirrors.npmjs.upstream_secret", TypeSecret, KindAgreed, ClassLive, "mirror"},
		{"mirrors.npmjs.upstream_ca_file", TypePath, KindAgreed, ClassLive, "mirror"},
		{"mirrors.npmjs.policy.deny", TypeEntries, KindAgreed, ClassLive, "policy"},
		{"types.npm.private_namespaces", TypeEntries, KindAgreed, ClassLive, "types"},
		{"pins", TypeEntries, KindAgreed, ClassLive, "pins"},
		{`oidc.role_map.mirror-admins`, TypeString, KindAgreed, ClassLive, "oidc"},
		{"api.rate_limit", TypeInt, KindAgreed, ClassLive, "api"},
		{"feed.max_age", TypeString, KindAgreed, ClassLive, "feed"},
		{"storage.dir", TypePath, KindNode, ClassRestart, "storage"},
		{"admin.tls_cert_file", TypePath, KindNode, ClassReload, "admin"},
		{"admin.addresses", TypeList, KindNode, ClassReload, "admin"},
		{"version", TypeInt, KindNode, ClassReload, "version"},
	} {
		k, err := ParseKey(c.path)
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
			continue
		}
		if k.Type != c.typ || k.Kind != c.kind || k.Class != c.class || k.Table() != c.table || k.Path != c.path {
			t.Errorf("%s: %+v, table %s", c.path, k, k.Table())
		}
	}
	for _, path := range []string{"", strings.Repeat("a", 401), "policy", "policy.cooldwon", "policy.cooldown.x",
		`"policy".cooldown`, "policy .cooldown", "mirrors", "mirrors.npmjs", `mirrors."".type`,
		"mirrors.npmjs.packages.x.cooldown", "mirrors.npmjs.packages.x", "exemptions[0].mirror", "policy..cooldown",
		"Policy.cooldown", "oidc.role_map", `oidc.role_map."mirror-admins"`} {
		if _, err := ParseKey(path); err == nil {
			t.Errorf("%q was read", path)
		}
	}
	if _, err := ParseKey("policy.nothing"); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("an unknown key: %v", err)
	}
}

func TestValueText(t *testing.T) {
	for _, c := range []struct {
		typ  KeyType
		v    any
		want string
	}{
		{TypeString, `7d "x"`, `"7d \"x\""`},
		{TypeSecret, "s", `"s"`},
		{TypeBool, true, "true"},
		{TypeInt, int64(20), "20"},
		{TypeList, []string{"a", "b"}, `["a", "b"]`},
	} {
		got, err := ValueText(c.typ, c.v)
		if err != nil || got != c.want {
			t.Errorf("%v: %q, %v", c.v, got, err)
			continue
		}
		back, err := ValueOf(got)
		if err != nil || !reflect.DeepEqual(back, c.v) {
			t.Errorf("%q read back as %#v, %v", got, back, err)
		}
	}
	for _, c := range []struct {
		typ KeyType
		v   any
	}{{TypeString, 1}, {TypeBool, "true"}, {TypeInt, int64(-1)}, {TypeInt, "1"}, {TypeList, "a"}, {TypePath, "/x"},
		{TypeEntries, []string{}}} {
		if _, err := ValueText(c.typ, c.v); err == nil {
			t.Errorf("%d %#v was taken", c.typ, c.v)
		}
	}
	if v, err := ValueOf("not set"); v != nil || err != nil {
		t.Errorf("not set: %v, %v", v, err)
	}
	if v, err := ValueOf("empty"); !reflect.DeepEqual(v, []string{}) || err != nil {
		t.Errorf("empty: %v, %v", v, err)
	}
	if _, err := ValueOf("{a = 1}"); err == nil {
		t.Error("an inline table was read")
	}
}

const storedFile = `version = 1

[policy]
cooldown = "7d"

[mirrors.npmjs]
type = "npm"
upstream = "https://registry.npmjs.org/"

[types.npm]
private_namespaces = ["@file/*"]
`

func TestLoadStored(t *testing.T) {
	st := Stored{Settings: map[string]string{
		"policy.cooldown":                                 `"1d"`,
		"mirrors.npmjs.policy.cooldown":                   `"14d"`,
		"mirrors.npmjs.cache.mode":                        `"keep"`,
		"mirrors.gone.policy.cooldown":                    `"2d"`,
		`mirrors.npmjs.packages.left-pad.policy.cooldown`: `"30d"`,
		"feed.max_age":                                    `"12h"`,
	}, Namespaces: map[string][]string{"npm": {"@db/*", "@file/*"}, "pypi": {"corp-billing"}}}
	s, err := LoadStored("mirror.toml", []byte(storedFile), st)
	if err != nil {
		t.Fatal(err)
	}
	if *s.Policy.Cooldown != 7*day || *s.Mirrors["npmjs"].Policy.Cooldown != 14*day ||
		s.Mirrors["npmjs"].Cache.Mode != "keep" || s.Mirrors["gone"] != nil {
		t.Errorf("settings: %+v", s.Mirrors["npmjs"])
	}
	if got := s.Types["npm"].PrivateNamespaces; !reflect.DeepEqual(got, []string{"@file/*", "@db/*"}) {
		t.Errorf("npm namespaces: %v", got)
	}
	if got := s.Types["pypi"].PrivateNamespaces; !reflect.DeepEqual(got, []string{"corp-billing"}) {
		t.Errorf("pypi namespaces: %v", got)
	}
	sources := map[string]string{}
	for _, l := range s.Lines() {
		sources[l.Key] = l.Source
	}
	for key, want := range map[string]string{"policy.cooldown": "file", "mirrors.npmjs.policy.cooldown": "database",
		"feed.max_age": "database", "types.npm.private_namespaces": "file",
		"types.pypi.private_namespaces": "database", "update.check": "default"} {
		if sources[key] != want {
			t.Errorf("%s: source %q, want %q", key, sources[key], want)
		}
	}
	if !s.FromDatabase("mirrors.npmjs.cache.mode") || s.FromFile("mirrors.npmjs.cache.mode") || !s.FromFile("policy.cooldown") {
		t.Error("FromDatabase and FromFile disagree with the sources")
	}
}

func TestLoadStoredWithoutFile(t *testing.T) {
	s, err := LoadStored("", nil, Stored{Settings: map[string]string{"update.check": "false"}})
	if err != nil {
		t.Fatal(err)
	}
	if s.Update.Check || s.FromFile("version") || !s.FromDatabase("update.check") {
		t.Errorf("settings without a file: %+v", s.Update)
	}
	if !reflect.DeepEqual(s.Mirrors, Defaults().Mirrors) {
		t.Errorf("mirrors: %v", s.Mirrors)
	}
}

func TestLoadStoredIgnoresSettings(t *testing.T) {
	file := storedFile + "\n[database]\nignore_settings = true\n"
	s, err := LoadStored("mirror.toml", []byte(file), Stored{Settings: map[string]string{"storage.dir": `"x"`,
		"feed.max_age": `"12h"`}})
	if err != nil {
		t.Fatal(err)
	}
	if s.FromDatabase("feed.max_age") || s.Feed.MaxAge == 12*time.Hour {
		t.Error("a setting of the database is in force while ignore_settings is true")
	}
}

func TestLoadStoredRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		st   Stored
		want string
	}{
		{"start setting", Stored{Settings: map[string]string{"storage.dir": `"x"`}}, "only the config file"},
		{"secret", Stored{Settings: map[string]string{"mirrors.npmjs.upstream_secret": `"env:X"`}},
			"only the config file"},
		{"unknown key", Stored{Settings: map[string]string{"policy.nothing": `"x"`}}, "names no key"},
		{"broken value", Stored{Settings: map[string]string{"feed.max_age": `"12h`}}, "cannot be read"},
		{"value of another type", Stored{Settings: map[string]string{"feed.max_age": "12"}}, "max_age"},
		{"value out of range", Stored{Settings: map[string]string{"api.rate_limit": "0"}}, "rate_limit"},
		{"shorter without reason", Stored{Settings: map[string]string{"mirrors.npmjs.policy.cooldown": `"1d"`}},
			"reason"},
		{"namespace not a list", Stored{Settings: map[string]string{"policy.cooldown": `"3d"`},
			Namespaces: map[string][]string{"npm": {"a b"}}}, "private_namespaces"},
		{"namespace of an unknown type", Stored{Namespaces: map[string][]string{"deb": {"a"}}}, "unknown package type"},
		{"a table in place of a value", Stored{Settings: map[string]string{"types.npm.policy.cooldown": `"7d"`,
			"policy.cooldown": `"8d"`}, Namespaces: map[string][]string{}}, ""},
	} {
		_, err := LoadStored("mirror.toml", []byte(storedFile), c.st)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := LoadStored("mirror.toml", []byte("version = 2\n"), Stored{}); err == nil {
		t.Error("a file of version 2 was read")
	}
	if _, err := LoadStored("mirror.toml", []byte("version = 1\ndatabase = 1\n"), Stored{}); err == nil {
		t.Error("a file with a value in place of [database] was read")
	}
	if _, err := insert(&Document{root: mustParse(t, "version = 1\nfeed = 1\n").root}, []string{"feed", "max_age"},
		value{}); err == nil {
		t.Error("a value was put below a value")
	}
}

// FuzzParseKey: a key path of a request of the admin API never panics, and a path it takes is written back the
// same way.
func FuzzParseKey(f *testing.F) {
	for _, s := range []string{"policy.cooldown", `mirrors.a.packages."@x/y".policy.cooldown`, `"a`, "a.", ".a",
		`mirrors."a\u0000".type`, "types.npm.private_namespaces", strings.Repeat("a.", 50)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		k, err := ParseKey(path)
		if err != nil {
			return
		}
		if joinPath(k.Names) != path || k.Path != path || k.Type == 0 {
			t.Fatalf("%q read as %+v", path, k)
		}
	})
}

func TestStoredHelpers(t *testing.T) {
	file := storedFile + `
[mirrors.npmjs.packages.left-pad.policy]
cooldown = "8d"

[mirrors.off]
type = "npm"
upstream = "https://registry.npmjs.org/"

[mirrors.pypi-main.cache]
mode = "keep"

[mirrors.pypi-main]
type = "pypi"
upstream = "https://pypi.org/simple/"
`
	s, err := LoadStored("mirror.toml", []byte(file), Stored{Settings: map[string]string{
		"mirrors.off.cache.mode": `"off"`}, Namespaces: map[string][]string{"npm": {"@db/*"}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"npmjs": "on", "off": "off", "pypi-main": "keep", "gone": ""} {
		if got := s.CacheMode(name); got != want {
			t.Errorf("CacheMode(%s) = %q", name, got)
		}
	}
	if got := s.FileNamespaces("npm"); !reflect.DeepEqual(got, []string{"@file/*"}) || s.FileNamespaces("deb") != nil {
		t.Errorf("FileNamespaces: %v", got)
	}
	for _, c := range []struct {
		level []string
		want  *Policy
	}{
		{nil, &s.Policy},
		{[]string{"types", "npm"}, &s.Types["npm"].Policy},
		{[]string{"types", "deb"}, nil},
		{[]string{"mirrors", "npmjs"}, &s.Mirrors["npmjs"].Policy},
		{[]string{"mirrors", "gone"}, nil},
		{[]string{"mirrors", "npmjs", "packages", "left-pad"}, s.Mirrors["npmjs"].Packages["left-pad"]},
		{[]string{"mirrors", "npmjs", "other"}, nil},
		{[]string{"feed"}, nil},
	} {
		if got := s.PolicyAt(c.level); got != c.want {
			t.Errorf("PolicyAt(%v) = %p, want %p", c.level, got, c.want)
		}
	}
	if QuoteKey("a b") != `"a b"` || QuoteKey("ab") != "ab" {
		t.Error("QuoteKey")
	}
}

// TestLoadStoredMirrors: a setting of a mirror that neither the file nor the database defines waits, and a mirror
// that the database defines takes its settings.
func TestLoadStoredMirrors(t *testing.T) {
	s, err := LoadStored("mirror.toml", []byte(storedFile), Stored{Settings: map[string]string{
		"mirrors.db.type": `"pypi"`, "mirrors.db.upstream": `"https://pypi.org/simple/"`,
		"mirrors.db.policy.cooldown": `"9d"`}})
	if err != nil {
		t.Fatal(err)
	}
	if m := s.Mirrors["db"]; m == nil || *m.Policy.Cooldown != 9*day || !s.FromDatabase("mirrors.db.type") {
		t.Errorf("the mirror of the database: %+v", m)
	}
	// A file with mirrors = 1 is no table of mirrors.
	if _, err := LoadStored("mirror.toml", []byte("version = 1\nmirrors = 1\n"), Stored{Settings: map[string]string{
		"mirrors.x.policy.cooldown": `"9d"`}}); err == nil {
		t.Error("a file with a value in place of [mirrors] was read")
	}
	// A namespace list of the file that is no list.
	if _, err := LoadStored("mirror.toml", []byte("version = 1\n[types.npm]\nprivate_namespaces = 1\n"),
		Stored{Namespaces: map[string][]string{"npm": {"@a/*"}}}); err == nil {
		t.Error("a namespace was added to a value that is no list")
	}
	if _, err := LoadStored("mirror.toml", []byte("version = 1\ntypes = 1\n"),
		Stored{Namespaces: map[string][]string{"npm": {"@a/*"}}}); err == nil {
		t.Error("a namespace was added below a value")
	}
	if _, err := LoadStored("mirror.toml", []byte("version = 1\n[types]\nnpm = 1\n"), Stored{}); err == nil {
		t.Error("a package type that is a value was read")
	}
	if _, err := LoadStored("mirror.toml", []byte("version = \n"), Stored{}); err == nil {
		t.Error("a broken file was read")
	}
}

// TestLoadStoredLeavesOutOtherMirrors: a setting of a mirror that is not in force, or that was saved for a mirror of
// another package type, is not applied, and a warning names the mirror. A setting without a type applies.
func TestLoadStoredLeavesOutOtherMirrors(t *testing.T) {
	file := storedFile + "\n[mirrors.py]\ntype = \"pypi\"\nupstream = \"https://pypi.org/simple/\"\n"
	s, err := LoadStored("mirror.toml", []byte(file), Stored{Settings: map[string]string{
		"mirrors.gone.cache.max_unused":  `"3d"`,
		"mirrors.py.cache.max_unused":    `"4d"`,
		"mirrors.py.cache.mode":          `"keep"`,
		"mirrors.npmjs.cache.max_unused": `"5d"`,
		"mirrors.db.type":                `"cargo"`,
		"mirrors.db.upstream":            `"https://index.crates.io/"`,
		"mirrors.db.cache.max_unused":    `"6d"`,
	}, Types: map[string]string{"mirrors.py.cache.max_unused": "npm", "mirrors.npmjs.cache.max_unused": "npm",
		"mirrors.db.type": "cargo", "mirrors.db.upstream": "cargo", "mirrors.db.cache.max_unused": "npm"}})
	if err != nil {
		t.Fatal(err)
	}
	if s.Mirrors["gone"] != nil || s.Mirrors["py"].Cache.MaxUnused != nil || s.Mirrors["db"].Cache.MaxUnused != nil {
		t.Errorf("a setting of another mirror is in force: %+v %+v", s.Mirrors["py"].Cache, s.Mirrors["db"].Cache)
	}
	if s.Mirrors["py"].Cache.Mode != "keep" {
		t.Errorf("a setting without a type: %+v", s.Mirrors["py"].Cache)
	}
	if got := s.Mirrors["npmjs"].Cache.MaxUnused; got == nil || *got != 5*day {
		t.Errorf("the setting of a mirror of the same type: %v", got)
	}
	var text []string
	for _, w := range s.Warnings(time.Now()) {
		text = append(text, w.Error())
	}
	all := strings.Join(text, "\n")
	for _, want := range []string{"mirror gone, which is not in force", "mirror py, which is now of another " +
		"package type", "mirror db, which is now of another package type"} {
		if !strings.Contains(all, want) {
			t.Errorf("warnings %q, want %q", all, want)
		}
	}
}

// TestLoadStoredNamesTheWayOut: a setting that stops the start names the key of the file and
// database.ignore_settings, and a setting that the file sets is not read at all.
func TestLoadStoredNamesTheWayOut(t *testing.T) {
	_, err := LoadStored("mirror.toml", []byte(storedFile), Stored{Settings: map[string]string{
		"feed.max_age": `"12h`}})
	if err == nil || !strings.Contains(err.Error(), "Set the key in the config file") ||
		!strings.Contains(err.Error(), "database.ignore_settings = true") ||
		strings.Contains(err.Error(), "Remove it with updateSettings") {
		t.Errorf("error %v, want the key of the file and ignore_settings", err)
	}
	_, err = LoadStored("mirror.toml", []byte(storedFile), Stored{Settings: map[string]string{"policy.nothing": "1"}})
	if err == nil || !strings.Contains(err.Error(), "database.ignore_settings = true") {
		t.Errorf("error %v, want ignore_settings", err)
	}
	if _, err := LoadStored("mirror.toml", []byte(storedFile), Stored{Settings: map[string]string{
		"policy.cooldown": `"7d`}}); err != nil {
		t.Errorf("a broken setting of a key that the file sets: %v", err)
	}
}

func TestFeedMaxAgeBound(t *testing.T) {
	if _, err := Load("mirror.toml", []byte("version = 1\n[feed]\nmax_age = \"31d\"\n")); err == nil ||
		!strings.Contains(err.Error(), `at most "30d"`) {
		t.Errorf("feed.max_age of 31 days: %v", err)
	}
	if s, err := Load("mirror.toml", []byte("version = 1\n[feed]\nmax_age = \"30d\"\n")); err != nil ||
		s.Feed.MaxAge != 30*day {
		t.Errorf("feed.max_age of 30 days: %v", err)
	}
}
