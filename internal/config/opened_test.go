// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"slices"
	"strings"
	"testing"
)

// pair returns the reason key and the owner key of key, with texts that name it.
func pair(key string) string {
	return key + "_reason = \"why " + key + "\"\n" + key + "_owner = \"owner " + key + "\"\n"
}

// openedFiles holds, for each key of the openings of a table, a file that opens it and the path that Opened gives.
// A key without an entry fails TestOpenedNamesEveryOpener, so a new opener cannot miss its audit log entry.
var openedFiles = map[string]struct{ file, path string }{
	"policy.dry_run_until": {"[policy]\ndry_run = true\ndry_run_until = \"never\"\nreason = \"measure\"\n" +
		pair("dry_run_until"), "policy.dry_run_until"},
	"policy.serve_private_namespaces": {"[types.npm]\nprivate_namespaces = [\"@x/*\"]\n" + npmMirror +
		"[mirrors.m.policy]\nserve_private_namespaces = [\"@x/*\"]\n" + pair("serve_private_namespaces"),
		"mirrors.m.policy.serve_private_namespaces"},
	"policy.allow_malware_release": {"[policy]\nallow_malware_release = true\n" + pair("allow_malware_release"),
		"policy.allow_malware_release"},
	"policy.approve_own_request": {"[policy]\napprove_own_request = true\n" + pair("approve_own_request"),
		"policy.approve_own_request"},
	"policy.external_sources": {npmMirror + "[mirrors.m.policy]\nexternal_sources = \"allow\"\n" +
		pair("external_sources"), "mirrors.m.policy.external_sources"},
	"mirror.pull_without_token": {npmMirror + "pull_without_token = true\n" + pair("pull_without_token"),
		"mirrors.m.pull_without_token"},
	"mirror.upstream_private_host": {"[mirrors.m]\ntype = \"npm\"\nupstream = \"https://npm.example.com/\"\n" +
		"upstream_private_host = \"npm.example.com\"\n" + pair("upstream_private_host"),
		"mirrors.m.upstream_private_host"},
	"mirror.upstream_plain_http": {"[mirrors.m]\ntype = \"npm\"\nupstream = \"http://npm.example.com/\"\n" +
		"upstream_private_host = \"npm.example.com\"\n" + pair("upstream_private_host") +
		"upstream_plain_http = true\n" + pair("upstream_plain_http"), "mirrors.m.upstream_plain_http"},
	"mirror.upstream_file_hosts": {npmMirror + "upstream_file_hosts = [\"files.example.com\"]\n" +
		pair("upstream_file_hosts"), "mirrors.m.upstream_file_hosts"},
	"mirror.upstream_token_servers": {"[mirrors.m]\ntype = \"oci\"\nupstream = \"https://r.example.com/\"\n" +
		"upstream_token_servers = [\"auth.example.com\"]\n" + pair("upstream_token_servers"),
		"mirrors.m.upstream_token_servers"},
	"oidc.private_host": {"[user]\npublic_url = \"https://a\"\n[admin]\npublic_url = \"https://b\"\n" +
		"[oidc]\nissuer = \"https://login.example.com/\"\nclient_id = \"m\"\nprivate_host = \"login.example.com\"\n" +
		pair("private_host") + "[oidc.role_map]\na = \"admin\"\n", "oidc.private_host"},
	"port.tls": {"[admin]\ntls = \"off\"\n", "admin.tls"},
	"release": {releasesOn + npmMirror + exemption("malware_releases", nil) +
		exemption("malware_releases", map[string]string{"version": `"8.14.2"`}), "malware_releases[1]"},
}

// openerCases returns the name of each opener as openedFiles keys it: each key of the openings of a table, and the
// [[malware_releases]] entries.
func openerCases() []string {
	keys := []string{"release"}
	for table, list := range map[string][]opening{"policy": (&Policy{}).openings(),
		"mirror": (&Mirror{}).openings(), "oidc": (&OIDC{}).openings(), "port": (&Listener{}).openings()} {
		for _, k := range openingKeys(list) {
			keys = append(keys, table+"."+k)
		}
	}
	slices.Sort(keys)
	return keys
}

func TestOpenedNamesEveryOpener(t *testing.T) {
	keys := openerCases()
	for _, k := range keys {
		c, ok := openedFiles[k]
		if !ok {
			t.Errorf("the opener %s has no case: add one to openedFiles", k)
			continue
		}
		checkOpened(t, k, c.file, c.path)
	}
	if len(openedFiles) != len(keys) {
		t.Errorf("openedFiles has %d cases for %d openers", len(openedFiles), len(keys))
	}
}

// checkOpened checks that Opened of file names path, with the texts of its case k.
func checkOpened(t *testing.T, k, file, path string) {
	t.Helper()
	key := path[strings.LastIndex(path, ".")+1:]
	var found *Opened
	for _, o := range mustLoad(t, file).Opened() {
		if o.Key == path {
			found = &o
		}
	}
	switch {
	case found == nil:
		t.Errorf("%s: Opened does not name %s", k, path)
	case k == "release" && (found.Package != "undici" || found.Version != "8.14.2" || found.Owner != "alice" ||
		found.Reason != "a fix" || found.Expires.IsZero()):
		t.Errorf("%s: Opened gives %+v", k, *found)
	case k != "release" && key != "tls" && (found.Reason != "why "+key || found.Owner != "owner "+key):
		t.Errorf("%s: Opened gives %+v", k, *found)
	}
}

func TestOpenedValues(t *testing.T) {
	s := mustLoad(t, "[repository]\ntls = \"off\"\n[user]\ntls = \"off\"\nweb_ui = false\napi = false\n"+
		"[admin]\ntls = \"proxy\"\ntrusted_proxies = [\"192.0.2.5\"]\n"+
		"[types.npm]\nprivate_namespaces = [\"@x/*\"]\n[types.npm.policy]\ndry_run = true\n"+
		"dry_run_until = \"never\"\nreason = \"measure\"\n"+pair("dry_run_until")+
		openedFiles["mirror.upstream_plain_http"].file+"upstream_file_hosts = [\"a.example\", \"b.example\"]\n"+
		pair("upstream_file_hosts")+"[mirrors.m.policy]\nserve_private_namespaces = [\"@x/*\"]\n"+
		pair("serve_private_namespaces"))
	want := []Opened{
		{Key: "repository.tls", Value: `"off"`},
		{Key: "admin.tls", Value: `"proxy"`},
		{Key: "types.npm.policy.dry_run_until", Value: `"never"`, Reason: "why dry_run_until",
			Owner: "owner dry_run_until"},
		{Key: "mirrors.m.upstream_private_host", Value: `"npm.example.com"`, Reason: "why upstream_private_host",
			Owner: "owner upstream_private_host", Mirror: "m"},
		{Key: "mirrors.m.upstream_plain_http", Value: "true", Reason: "why upstream_plain_http",
			Owner: "owner upstream_plain_http", Mirror: "m"},
		{Key: "mirrors.m.upstream_file_hosts", Value: `["a.example", "b.example"]`, Reason: "why upstream_file_hosts",
			Owner: "owner upstream_file_hosts", Mirror: "m"},
		{Key: "mirrors.m.policy.serve_private_namespaces", Value: `["@x/*"]`, Reason: "why serve_private_namespaces",
			Owner: "owner serve_private_namespaces", Mirror: "m"},
	}
	if got := s.Opened(); !slices.Equal(got, want) {
		t.Errorf("Opened =\n%+v\nwant\n%+v", got, want)
	}
	if got := Defaults().Opened(); len(got) != 0 {
		t.Errorf("Opened of the defaults = %+v", got)
	}
	closed := mustLoad(t, npmMirror+"pull_without_token = false\n[mirrors.m.policy]\nexternal_sources = \"block\"\n"+
		"[policy]\ndry_run = true\ndry_run_until = \"2026-12-31T00:00:00Z\"\nreason = \"r\"\n"+
		"allow_malware_release = false\n")
	if got := closed.Opened(); len(got) != 0 {
		t.Errorf("Opened of keys that open nothing = %+v", got)
	}
}

// TestOpenerTextsTheAuditLogRefuses holds the reasons and owners that go into the audit log to its rules
// (safetext.Check): a text that `mirror config check` passes must not stop the start.
func TestOpenerTextsTheAuditLogRefuses(t *testing.T) {
	const invisible = "has a tab, a line separator, or an invisible character that changes how text shows."
	reason := func(v string) string {
		return npmMirror + "pull_without_token = true\npull_without_token_reason = \"" + v + "\"\n" +
			"pull_without_token_owner = \"bob\"\n"
	}
	release := func(k, v string) string {
		return releasesOn + npmMirror + exemption("malware_releases", map[string]string{k: `"` + v + `"`})
	}
	runLoadCases(t, []loadCase{
		{"tab", reason(`a\tb`), "m.toml:6:29: mirrors.m.pull_without_token_reason " + invisible},
		{"zero-width space", reason(`a\u200Bb`), "m.toml:6:29: mirrors.m.pull_without_token_reason " + invisible},
		{"right-to-left override", reason(`a\u202Eb`), "pull_without_token_reason " + invisible},
		{"line separator", reason(`a\u2028b`), "pull_without_token_reason " + invisible},
		{"token", reason("mirror_" + "pull_x"), "m.toml:6:29: mirrors.m.pull_without_token_reason holds text in " +
			"the form of a token of mirror. Remove it. The text goes into the audit log."},
		{"long", reason(strings.Repeat("r", 4097)), "pull_without_token_reason has 4097 bytes; at most 4096."},
		{"owner", npmMirror + "pull_without_token = true\npull_without_token_reason = \"lab\"\n" +
			"pull_without_token_owner = \"b\\u200Bob\"\n", "m.toml:7:28: mirrors.m.pull_without_token_owner " + invisible},
		{"policy owner", "[policy]\napprove_own_request = true\napprove_own_request_reason = \"one admin\"\n" +
			"approve_own_request_owner = \"Mirror_API_x\"\n", "m.toml:5:29: policy.approve_own_request_owner holds text"},
		{"release owner", release("owner", `al\tice`), "m.toml:13:9: malware_releases.owner " + invisible},
		{"release reason", release("reason", "mirror_"+"api_x"), "malware_releases.reason holds text in the form"},
	})
}
