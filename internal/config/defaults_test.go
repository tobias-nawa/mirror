// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// readDoc reads a page of the repository. The tests compare the code with the pages that specify it.
func readDoc(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// values returns the exported settings without the record of where each value came from.
func values(s *Settings) Settings {
	v := *s
	v.file, v.origin, v.warnings = "", nil, nil
	return v
}

func TestDefaultsEqualAFileWithOnlyTheVersion(t *testing.T) {
	s := mustLoad(t, "")
	if !reflect.DeepEqual(values(s), values(Defaults())) {
		t.Errorf("Load of version = 1 differs from Defaults:\n%+v\n%+v", values(s), values(Defaults()))
	}
	if Defaults() == Defaults() || Defaults().Types["npm"] == Defaults().Types["npm"] {
		t.Errorf("Defaults returns shared values")
	}
}

func TestDefaultFileIsTheBlockOfTheReference(t *testing.T) {
	ref := readDoc(t, "docs/use/config-reference.md")
	_, block, ok := strings.Cut(ref, "\n## Default file\n")
	if !ok {
		t.Fatal("the reference has no section Default file")
	}
	_, block, _ = strings.Cut(block, "```toml\n")
	block, _, _ = strings.Cut(block, "```\n")
	if block != DefaultFile {
		t.Errorf("DefaultFile differs from the block of docs/use/config-reference.md; copy the block")
	}
}

func TestDefaultFileLoadsToTheDefaults(t *testing.T) {
	s, err := Load("mirror.toml", []byte(DefaultFile))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(values(s), values(Defaults())) {
		t.Errorf("the default file does not load to Defaults")
	}
	if w := s.Warnings(time.Now()); len(w) != 0 {
		t.Errorf("warnings: %v", w)
	}
}

// TestDefaultFileCommentsShowTheDefaults removes the "#" of every line that shows a default, outside the examples,
// and checks that the file still loads to the defaults: each commented value is the built-in one.
func TestDefaultFileCommentsShowTheDefaults(t *testing.T) {
	keyLine := regexp.MustCompile(`^# [a-z_]+ = `)
	var out []string
	inExample, n := false, 0
	for _, line := range strings.Split(DefaultFile, "\n") {
		switch {
		case line == "# example:":
			inExample = true
		case line == "":
			inExample = false
		case !inExample && keyLine.MatchString(line):
			line = strings.TrimPrefix(line, "# ")
			n++
		}
		out = append(out, line)
	}
	s, err := Load("mirror.toml", []byte(strings.Join(out, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	// The lines compare the values in force: install_scripts is set at the level of npm in the file and is a
	// built-in value of npm in Defaults.
	got, want := lineValues(s), lineValues(Defaults())
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the commented values differ from the built-in defaults:\n%v\n%v", got, want)
	}
	if len(s.origin) != n+1 || n < 40 {
		t.Errorf("uncommented %d lines, the file sets %d keys", n, len(s.origin))
	}
}

func lineValues(s *Settings) map[string]string {
	m := map[string]string{}
	for _, l := range s.Lines() {
		m[l.Key] = l.Value
	}
	return m
}

// refRow is one row of a table of docs/use/config-reference.md with the columns Key, Type, Default.
type refRow struct {
	keys []string // the keys of the row, with <port>, <name>, and <type> filled in
	def  string
}

func referenceRows(t *testing.T) []refRow {
	ref := readDoc(t, "docs/use/config-reference.md")
	var rows []refRow
	inTable := false
	for _, line := range strings.Split(ref, "\n") {
		if strings.HasPrefix(line, "| Key | Type | Default |") {
			inTable = true
			continue
		}
		if !strings.HasPrefix(line, "|") {
			inTable = false
		}
		cells := strings.Split(line, "|")
		if !inTable || len(cells) < 4 || strings.HasPrefix(line, "|---") {
			continue
		}
		var keys []string
		for _, k := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(cells[1], -1) {
			keys = append(keys, expandKey(k[1])...)
		}
		rows = append(rows, refRow{keys: keys, def: strings.TrimSpace(cells[3])})
	}
	if len(rows) < 80 {
		t.Fatalf("found %d rows in the reference", len(rows))
	}
	return rows
}

func expandKey(k string) []string {
	k = strings.ReplaceAll(k, "mirrors.<name>", "mirrors.m")
	k = strings.ReplaceAll(k, "types.<type>", "types.npm")
	if rest, ok := strings.CutPrefix(k, "<port>."); ok {
		return []string{"repository." + rest, "user." + rest, "admin." + rest}
	}
	return []string{k}
}

const oidcBase = "[user]\npublic_url = \"https://a\"\n[admin]\npublic_url = \"https://b\"\n" +
	"[oidc]\nissuer = \"https://login.example.com/\"\nclient_id = \"mirror\"\n"

// withKey returns a file that sets key to value, and the same file without the key.
func withKey(key, value string) (with, without string) {
	table, name := key[:strings.LastIndex(key, ".")], key[strings.LastIndex(key, ".")+1:]
	set := name + " = " + value + "\n"
	switch {
	case table == "mirrors.m":
		return npmMirror + set, npmMirror
	case table == "oidc":
		roles := "[oidc.role_map]\nadmins = \"admin\"\n"
		return oidcBase + set + roles, oidcBase + roles
	case key == "policy.install_scripts":
		table = "types.npm.policy"
	case key == "policy.external_sources":
		return npmMirror + "[mirrors.m.policy]\n" + set, npmMirror
	}
	return "[" + table + "]\n" + set, ""
}

func lineOf(s *Settings, key string) (Line, bool) {
	for _, l := range s.Lines() {
		if l.Key == key || key == "policy.install_scripts" && l.Key == "types.npm.policy.install_scripts" ||
			key == "policy.external_sources" && l.Key == "mirrors.m.policy.external_sources" {
			return l, true
		}
	}
	return Line{}, false
}

// TestDefaultsMatchTheReference checks each default of docs/use/config-reference.md: a file that writes the default
// of the reference gives the same value as a file that leaves the key out.
func TestDefaultsMatchTheReference(t *testing.T) {
	portDefault := regexp.MustCompile("`(\\d+)` for `(\\w+)`")
	checked := map[string]bool{}
	for _, row := range referenceRows(t) {
		for _, key := range row.keys {
			if !strings.Contains(key, ".") || strings.Contains(key, "<") {
				continue // a key of an entry, or a table name
			}
			checked[key] = true
			value := strings.Trim(row.def, "`")
			if m := portDefault.FindAllStringSubmatch(row.def, -1); m != nil {
				for _, p := range m {
					if strings.HasPrefix(key, p[2]+".") {
						value = p[1]
					}
				}
			}
			checkDefault(t, key, row.def, value)
		}
	}
	for _, l := range Defaults().Lines() {
		lists := map[string]bool{"version": true, "mirrors": true, "exemptions": true, "malware_releases": true,
			"pins": true}
		// The reason and the owner of an opener are the rows <key>_reason and <key>_owner of the reference.
		base := l.Key[:strings.LastIndex(l.Key, ".")+1] + pairBase(l.Key[strings.LastIndex(l.Key, ".")+1:])
		if !checked[l.Key] && !checked[base] && !strings.HasPrefix(l.Key, "types.") && !lists[l.Key] {
			t.Errorf("%s is not in a table of the reference", l.Key)
		}
	}
}

func checkDefault(t *testing.T, key, cell, value string) {
	t.Helper()
	switch {
	case cell == "required" || cell == "" || strings.HasPrefix(cell, "see "):
	case cell == "not set" || cell == "empty" || cell == "per package type":
		checkUnset(t, key, cell)
	case strings.Contains(cell, "03-security-defaults.md"):
		checkFeedDefault(t)
	default:
		with, without := withKey(key, value)
		got, ok1 := lineOf(mustLoad(t, with), key)
		want, ok2 := lineOf(mustLoad(t, without), key)
		if !ok1 || !ok2 || got.Value != want.Value || got.Source != "file" || want.Source != "default" {
			t.Errorf("%s: the reference default %s gives %+v, the built-in default is %+v", key, value, got, want)
		}
	}
}

// checkUnset checks a key whose default is no value: it is not shown, or shown without a value.
func checkUnset(t *testing.T, key, cell string) {
	t.Helper()
	base := ""
	if strings.HasPrefix(key, "mirrors.m.") {
		base = npmMirror
	}
	l, ok := lineOf(mustLoad(t, base), key)
	if key == "repository.public_url" {
		// Not set, the line shows the address derived from tls.names and repository.port.
		if !ok || l.Value != `"https://localhost:6477"` || l.Source != "default" {
			t.Errorf("%s: the derived default is %+v", key, l)
		}
		return
	}
	if ok && l.Value != valueNotSet && l.Value != "[]" && l.Value != valueEmpty {
		t.Errorf("%s: the reference says %q, the default is %s", key, cell, l.Value)
	}
}

// checkFeedDefault compares feed.max_age with the starting value of docs/concepts/03-security-defaults.md, which
// the reference points to.
func checkFeedDefault(t *testing.T) {
	t.Helper()
	row := regexp.MustCompile("\\(`feed.max_age`\\) \\| (\\d+) hours").FindStringSubmatch(
		readDoc(t, "docs/concepts/03-security-defaults.md"))
	if row == nil || row[1]+"h" != formatDurationHours(Defaults().Feed.MaxAge) {
		t.Errorf("feed.max_age: 03-security-defaults.md says %v, the default is %v", row, Defaults().Feed.MaxAge)
	}
}

func formatDurationHours(d time.Duration) string { return strings.TrimSuffix(d.String(), "0m0s") }

// TestTypeCacheMatchesTheStorageConcept compares the built-in values per package type with the table of
// docs/concepts/09-storage-and-cache.md.
func TestTypeCacheMatchesTheStorageConcept(t *testing.T) {
	doc := readDoc(t, "docs/concepts/09-storage-and-cache.md")
	names := map[string][]string{
		"Go modules": {"go"}, "PyPI": {"pypi"}, "npm": {"npm"}, "Cargo": {"cargo"}, "Maven": {"maven"},
		"NuGet": {"nuget"}, "OCI": {"oci"}, "Linux distribution packages": {"rpm", "apt", "apk", "pacman"},
	}
	row := regexp.MustCompile(`(?m)^\| ([A-Za-z ]+) \| (\d+) (MiB|MB|GB) \|[^|]*\| (\d+) minutes? \|`)
	found := 0
	for _, m := range row.FindAllStringSubmatch(doc, -1) {
		for _, typ := range names[m[1]] {
			found++
			size, _ := parseSize(m[2] + m[3])
			ttl, _ := parseDuration(m[4] + "m")
			gotSize, gotTTL, ok := TypeCacheDefaults(typ)
			if !ok || gotSize != size || gotTTL != ttl {
				t.Errorf("%s: built-in %v and %v, the concept says %v and %v", typ, gotSize, gotTTL, size, ttl)
			}
		}
	}
	if found != len(packageTypes) {
		t.Errorf("found %d package types in the table, want %d", found, len(packageTypes))
	}
	if _, _, ok := TypeCacheDefaults("deb"); ok {
		t.Errorf("TypeCacheDefaults knows a type that does not exist")
	}
}

// TestDefaultsAreTheStartWithoutAFile compares the built-in defaults with the row "no config file" of
// docs/concepts/07-configuration.md: the three ports on loopback, on their port numbers, with TLS from the CA of
// mirror, the metrics port off, the cluster port closed, and no mirror.
func TestDefaultsAreTheStartWithoutAFile(t *testing.T) {
	m := regexp.MustCompile(`\| no config file \| The three ports listen on loopback, on (\d+) \(repository\), (\d+) ` +
		`\(user\), and (\d+) \(admin\) \(\[decision \d+\]\([^)]*\)\), with TLS from the CA of mirror ` +
		`\(\[decision \d+\]\([^)]*\)\)\. The metrics port is ` +
		`off, and the cluster port is closed\. \|`).FindStringSubmatch(readDoc(t, "docs/concepts/07-configuration.md"))
	if m == nil {
		t.Fatal("07-configuration.md has no row \"no config file\" in the form this test checks")
	}
	s := Defaults()
	for i, ln := range []Listener{s.Repository.Listener, s.User.Listener, s.Admin.Listener} {
		checkLoopbackPort(t, ln, m[i+1])
	}
	if !s.User.WebUI || !s.User.API || !s.Admin.WebUI || !s.Admin.API {
		t.Errorf("a web UI or an API is off without a file: %+v %+v", s.User, s.Admin)
	}
	if s.Metrics.Enabled {
		t.Errorf("the metrics port is on without a file")
	}
	// This version has no cluster port: no setting can open one.
	for _, l := range s.Lines() {
		if strings.HasPrefix(l.Key, "cluster") {
			t.Errorf("setting %s: the cluster port must be closed without a file", l.Key)
		}
	}
	if len(s.Mirrors) != 0 || len(s.Exemptions)+len(s.MalwareReleases)+len(s.Pins) != 0 {
		t.Errorf("without a file nothing is served: %+v", s)
	}
}

// checkLoopbackPort checks one port of the start without a file: on loopback, on port, with TLS from the CA of mirror.
func checkLoopbackPort(t *testing.T, ln Listener, port string) {
	t.Helper()
	if strconv.Itoa(ln.Port) != port || ln.TLS != TLSMirrorCA || len(ln.Addresses) == 0 {
		t.Errorf("%+v, the concept says port %s with TLS from the CA of mirror", ln, port)
	}
	for _, a := range ln.Addresses {
		if !a.IsLoopback() {
			t.Errorf("port %s listens on %v, not on loopback", port, a)
		}
	}
}

// TestDatabaseWarnings: a mirror that the admin API added gets the warnings of a mirror of the file, without a line.
func TestDatabaseWarnings(t *testing.T) {
	s := Defaults()
	s.Repository.Addresses = []netip.Addr{netip.IPv6Unspecified()}
	s.Mirrors = map[string]*Mirror{
		"db":   {Type: "npm", Database: true, UpstreamPlainHTTP: true, PullWithoutToken: true},
		"file": {Type: "npm", UpstreamPlainHTTP: true},
	}
	// The start logs FileWarnings, then DatabaseWarnings: each warning once.
	if file := s.FileWarnings(time.Now()); len(file) != 0 {
		t.Errorf("the file warnings hold a mirror of the database: %v", file)
	}
	got := s.Warnings(time.Now())
	if len(got) != 2 || got[0].File != "database" || !strings.Contains(got[0].Msg, "mirror db reaches") ||
		!strings.Contains(got[1].Msg, "mirror db serves pulls without a token") {
		t.Fatalf("warnings %v", got)
	}
	s.Repository.Addresses = []netip.Addr{netip.IPv6Loopback()}
	if got := s.DatabaseWarnings(); len(got) != 1 {
		t.Errorf("on loopback: %v", got)
	}
}

// TestPackageTypes: the list is a copy, so a caller cannot change the types the loader accepts.
func TestPackageTypes(t *testing.T) {
	got := PackageTypes()
	if !slices.Equal(got, packageTypes) {
		t.Fatalf("PackageTypes = %v", got)
	}
	got[0] = "changed"
	if packageTypes[0] != "go" {
		t.Error("PackageTypes returned the list of the loader")
	}
}
