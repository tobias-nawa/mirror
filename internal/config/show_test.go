// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestLines(t *testing.T) {
	s := mustLoad(t, `
[repository]
tls = "proxy"
trusted_proxies = ["192.0.2.5", "198.51.100.0/24"]
[policy]
cooldown = "7d"
[types.npm]
private_namespaces = ["@x/*"]
[[types.npm.policy.deny]]
package = "event-stream"
reason = "GHSA-mh6f-8j2x-4483"
[cache]
max_artifact_size = "2GB"
`+npmMirror+`
[mirrors.m.packages."left-pad".policy]
cooldown = "14d"
[mirrors.m.policy]
dry_run = true
dry_run_until = "never"
dry_run_until_reason = "measure"
dry_run_until_owner = "bob"
reason = "measure"
[user]
public_url = "https://a"
[admin]
public_url = "https://b"
[oidc]
issuer = "https://login.example.com/"
client_id = "mirror"
client_secret = "env:MIRROR_OIDC_CLIENT_SECRET"
[oidc.role_map]
"mirror admins" = "admin"
`)
	got := lineValues(s)
	sources := map[string]string{}
	for _, l := range s.Lines() {
		sources[l.Key] = l.Source
	}
	for key, want := range map[string]string{
		"policy.cooldown":                             `"7d" file`,
		"policy.dry_run":                              "false default",
		"repository.trusted_proxies":                  `["192.0.2.5", "198.51.100.0/24"] file`,
		"types.npm.private_namespaces":                `["@x/*"] file`,
		"types.npm.policy.deny[0].package":            `"event-stream" file`,
		"types.npm.policy.install_scripts":            `"flag" default`,
		"mirrors.m.upstream_auth":                     `"none" default`,
		"mirrors.m.pull_without_token":                "false default",
		"mirrors.m.policy.dry_run_until":              `"never" file`,
		"mirrors.m.policy.dry_run_until_owner":        `"bob" file`,
		"mirrors.m.policy.external_sources":           `"block" default`,
		"policy.allow_malware_release_reason":         "not set default",
		"repository.public_url":                       `"https://localhost:6477" default`,
		`mirrors.m.packages.left-pad.policy.cooldown`: `"14d" file`,
		"oidc.client_secret":                          `"env:MIRROR_OIDC_CLIENT_SECRET" file`,
		`oidc.role_map."mirror admins"`:               `"admin" file`,
		"cache.max_artifact_size":                     `"2GB" file`,
		"cache.min_free_disk":                         `"10%" default`,
	} {
		if g := got[key] + " " + sources[key]; g != want {
			t.Errorf("%s = %s, want %s", key, g, want)
		}
	}
	for _, key := range []string{"policy.install_scripts", "policy.allow", "types.npm.cache.max_artifact_size",
		"types.go.policy.cooldown", "mirrors.m.upstream_user", "mirrors.m.policy.cooldown"} {
		if v, ok := got[key]; ok {
			t.Errorf("%s is shown as %s; it is not set at this level", key, v)
		}
	}
}

func TestSettingsNeverPrintASecret(t *testing.T) {
	const secret = "the-secret-value"
	t.Setenv("MIRROR_OIDC_CLIENT_SECRET", secret)
	s := mustLoad(t, "[user]\npublic_url = \"https://a\"\n[admin]\npublic_url = \"https://b\"\n[oidc]\n"+
		"issuer = \"https://login.example.com/\"\nclient_id = \"mirror\"\n"+
		"client_secret = \"env:MIRROR_OIDC_CLIENT_SECRET\"\n[oidc.role_map]\na = \"admin\"\n")
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{string(data), fmt.Sprintf("%v %+v %#v %s", s, s, s, s.OIDC.ClientSecret)}
	for _, l := range s.Lines() {
		texts = append(texts, l.Value)
	}
	for _, text := range texts {
		if strings.Contains(text, secret) {
			t.Errorf("the settings print the secret: %.200s", text)
		}
	}
	if !strings.Contains(string(data), `"ClientSecret":"env:MIRROR_OIDC_CLIENT_SECRET"`) {
		t.Errorf("JSON does not hold the reference: %s", data)
	}
}

func TestWarnings(t *testing.T) {
	cyrillic := "l\u0435ft-pad"
	s := mustLoad(t, `
[repository]
addresses = ["0.0.0.0"]
tls = "off"
[user]
tls = "off"
public_url = "http://a"
[admin]
tls = "off"
web_ui = false
api = false
[policy]
dry_run = true
dry_run_until = "2026-12-01T00:00:00Z"
reason = "measure"
[types.npm]
private_namespaces = ["`+cyrillic+`"]
`+npmMirror+`pull_without_token = true
pull_without_token_reason = "lab"
pull_without_token_owner = "bob"
[mirrors.p]
type = "npm"
upstream = "http://npm.example.com/"
upstream_private_host = "npm.example.com"
upstream_private_host_reason = "internal"
upstream_private_host_owner = "bob"
upstream_plain_http = true
upstream_plain_http_reason = "no TLS"
upstream_plain_http_owner = "bob"
[[mirrors.p.policy.deny]]
package = "`+cyrillic+`"
reason = "look-alike"
[[exemptions]]
mirror = "m"
package = "a"
version = "1"
owner = "alice"
reason = "r"
expires = "2026-12-07T00:00:00Z"
`)
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	got := s.Warnings(now).Error()
	for _, want := range []string{
		`m.toml:5:7: warning: repository.tls is "off": tokens, passwords`,
		`m.toml:7:7: warning: user.tls is "off"`,
		"m.toml:15:17: warning: the dry run of policy ended at 2026-12-01T00:00:00Z",
		"m.toml:18:22: warning: the package name has a character outside ASCII.",
		"m.toml:22:22: warning: the mirror m serves pulls without a token on an address that is not loopback.",
		"m.toml:31:23: warning: the mirror p reaches its upstream over plain HTTP.",
		"m.toml:34:1: warning: the package name has a character outside ASCII.",
		"m.toml:37:1: warning: the exemption expired at 2026-12-07T00:00:00Z and has no effect.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("warnings:\n%s\nwant %q", got, want)
		}
	}
	if strings.Contains(got, "admin.tls") {
		t.Errorf("a port that is not opened gets a warning")
	}
	if w := s.Warnings(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)); strings.Contains(w.Error(), "expired") ||
		strings.Contains(w.Error(), "ended") {
		t.Errorf("warnings before the end: %v", w)
	}
}
