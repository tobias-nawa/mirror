// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
)

const pullWithoutToken = `pull_without_token = true
pull_without_token_reason = "build machines in the lab have no token"
pull_without_token_owner = "bob"
`

// auditEntries returns the entries of kind in the audit log of the running mirror, the newest first.
func auditEntries(t *testing.T, r *running, kind audit.Kind) []audit.Entry {
	t.Helper()
	log, err := audit.New(context.Background(), r.n.st, r.n.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	page, err := log.Query(context.Background(), audit.Filter{Kind: kind}, audit.Cursor{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return page.Entries
}

func TestServePullsWithoutToken(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	up := newFakeRegistry(t)
	r := startServe(t, testConfig(t, root, pullWithoutToken), up)

	r.want(r.url("repository", "/npm/npmjs/demo"), "", http.StatusOK, `"1.0.0"`)
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), "", http.StatusOK, "tgz demo 1.0.0")

	served := auditEntries(t, r, audit.PackageFirstDownload)
	if len(served) != 1 {
		t.Fatalf("first-download entries = %d, want 1", len(served))
	}
	addr, err := netip.ParseAddr(served[0].Address)
	if err != nil || !addr.IsLoopback() {
		t.Errorf("the entry names the address %q, want the loopback address of the client", served[0].Address)
	}
	if want := audit.Client(addr).String(); served[0].Actor != want {
		t.Errorf("actor = %q, want %q", served[0].Actor, want)
	}

	starts := auditEntries(t, r, audit.ConfigStart)
	if len(starts) != 1 {
		t.Fatalf("config.start entries = %d, want 1", len(starts))
	}
	s := starts[0]
	details := string(s.Details)
	if s.Mirror != "npmjs" || s.Actor != audit.System.String() || s.Reason != "build machines in the lab have no token" ||
		!strings.Contains(details, `"mirrors.npmjs.pull_without_token"`) || !strings.Contains(details, `"bob"`) {
		t.Errorf("config.start entry = %+v, details %s", s, details)
	}
}

func TestServeWritesTheOpenerAtEveryStart(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	up := newFakeRegistry(t)
	path := testConfig(t, root, pullWithoutToken)
	r := startServe(t, path, up)
	r.stop()
	r = startServe(t, path, up)
	if got := len(auditEntries(t, r, audit.ConfigStart)); got != 2 {
		t.Errorf("config.start entries after two starts = %d, want 2", got)
	}
}

func TestServeWritesNoOpenerWithoutTheSetting(t *testing.T) {
	t.Parallel()
	r := startServe(t, testConfig(t, t.TempDir(), ""), newFakeRegistry(t))
	if got := auditEntries(t, r, audit.ConfigStart); len(got) != 0 {
		t.Errorf("config.start entries = %+v, want none", got)
	}
}

func TestOpenCoreRefusesAnOpenerItCannotRecord(t *testing.T) {
	t.Parallel()
	n := openNode(t)
	// A reason with the form of a token cannot enter the audit log, so the start stops.
	n.settings().Mirrors["npmjs"] = &config.Mirror{Type: "npm", Upstream: "https://registry.example/",
		PullWithoutToken: true, PullWithoutTokenReason: "mirror_" + "pull_x", PullWithoutTokenOwner: "bob"}
	err := n.openCore(startOptions{feed: notListed{}})
	if err == nil || !strings.Contains(err.Error(), "mirrors.npmjs.pull_without_token") {
		t.Errorf("openCore = %v, want the error of the opener", err)
	}
}

// everyOpener is a config file that opens every strict default that has a setting.
const everyOpener = `version = 1
[repository]
tls = "off"
[user]
public_url = "https://a"
tls = "proxy"
trusted_proxies = ["192.0.2.5"]
[admin]
public_url = "http://b"
tls = "off"
[policy]
allow_malware_release = true
allow_malware_release_reason = "false reports"
allow_malware_release_owner = "alice"
approve_own_request = true
approve_own_request_reason = "one admin"
approve_own_request_owner = "alice"
[types.npm]
private_namespaces = ["@x/*"]
[types.npm.policy]
dry_run = true
dry_run_until = "never"
reason = "measure"
dry_run_until_reason = "measure first"
dry_run_until_owner = "bob"
[mirrors.m]
type = "npm"
upstream = "http://npm.example.com/"
upstream_private_host = "npm.example.com"
upstream_private_host_reason = "internal"
upstream_private_host_owner = "bob"
upstream_plain_http = true
upstream_plain_http_reason = "no TLS yet"
upstream_plain_http_owner = "carol"
upstream_file_hosts = ["files.example.com"]
upstream_file_hosts_reason = "our CDN"
upstream_file_hosts_owner = "bob"
pull_without_token = true
pull_without_token_reason = "lab"
pull_without_token_owner = "bob"
[mirrors.m.policy]
serve_private_namespaces = ["@x/*"]
serve_private_namespaces_reason = "ours"
serve_private_namespaces_owner = "bob"
external_sources = "allow"
external_sources_reason = "a pinned git commit"
external_sources_owner = "alice"
[oidc]
issuer = "https://login.example.com/"
client_id = "m"
private_host = "login.example.com"
private_host_reason = "internal provider"
private_host_owner = "bob"
[oidc.role_map]
a = "admin"
[[malware_releases]]
mirror = "m"
package = "undici"
version = "8.14.1"
owner = "alice"
reason = "a false report"
expires = "2027-01-31T00:00:00Z"
`

// startEntries returns the config.start entries of log by the key they name.
func startEntries(t *testing.T, log *audit.Log) map[string]audit.Entry {
	t.Helper()
	page, err := log.Query(context.Background(), audit.Filter{Kind: audit.ConfigStart}, audit.Cursor{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]audit.Entry{}
	for _, e := range page.Entries {
		var d struct{ Notes []audit.Note }
		if err := json.Unmarshal(e.Details, &d); err != nil || len(d.Notes) < 2 || d.Notes[0].Name != "key" {
			t.Fatalf("details %s: %v", e.Details, err)
		}
		if _, twice := named[d.Notes[0].Value]; twice {
			t.Errorf("two entries name %s", d.Notes[0].Value)
		}
		named[d.Notes[0].Value] = e
	}
	return named
}

// auditEveryOpener runs auditOpeners with everyOpener and returns the settings, the entries by key, and the log.
func auditEveryOpener(t *testing.T) (*config.Settings, map[string]audit.Entry, string) {
	t.Helper()
	n := openNode(t)
	var logs bytes.Buffer
	n.log = slog.New(slog.NewTextHandler(&logs, nil))
	s, err := config.Load("m.toml", []byte(everyOpener))
	if err != nil {
		t.Fatal(err)
	}
	n.live = config.NewLive(s)
	ctx := context.Background()
	log, err := audit.New(ctx, n.st, n.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.openAlerts(log); err != nil {
		t.Fatal(err)
	}
	if err := n.auditOpeners(ctx, log); err != nil {
		t.Fatal(err)
	}
	return s, startEntries(t, log), logs.String()
}

func TestAuditOpenersNamesEverySetting(t *testing.T) {
	t.Parallel()
	s, named, _ := auditEveryOpener(t)
	opened := s.Opened()
	if len(named) != len(opened) || len(opened) != 14 {
		t.Errorf("config.start entries = %d, opened settings = %d, want 14 each", len(named), len(opened))
	}
	for _, o := range opened {
		e, ok := named[o.Key]
		switch {
		case !ok:
			t.Errorf("no config.start entry names %s", o.Key)
		case e.Reason != o.Reason || e.Mirror != o.Mirror || o.Owner != "" && !strings.Contains(string(e.Details),
			`{"name":"owner","value":"`+o.Owner+`"}`):
			t.Errorf("the entry of %s = %+v, details %s", o.Key, e, e.Details)
		}
	}
	for _, key := range []string{"repository.tls", "admin.tls", "oidc.private_host", "mirrors.m.policy.external_sources",
		"types.npm.policy.dry_run_until"} {
		if _, ok := named[key]; !ok {
			t.Errorf("no config.start entry names %s", key)
		}
	}
}

func TestAuditOpenersNamesReleasesAndProxies(t *testing.T) {
	t.Parallel()
	_, named, _ := auditEveryOpener(t)
	release := named["malware_releases[0]"]
	if release.Mirror != "m" || release.Package != "undici" || release.Version != "8.14.1" ||
		release.Reason != "a false report" || !strings.Contains(string(release.Details),
		`{"name":"owner","value":"alice"},{"name":"expires","value":"2027-01-31T00:00:00Z"}`) {
		t.Errorf("the entry of the release = %+v, details %s", release, release.Details)
	}
	if d := string(named["user.tls"].Details); !strings.Contains(d, `{"name":"value","value":"\"proxy\""}`) {
		t.Errorf("the entry of user.tls has details %s", d)
	}
}

// TestAuditOpenersRaisesDefaultOpened checks one alert default-opened at level INFO for each opened setting, a port
// behind a proxy included.
func TestAuditOpenersRaisesDefaultOpened(t *testing.T) {
	t.Parallel()
	s, _, logs := auditEveryOpener(t)
	alerts := map[string]string{}
	for line := range strings.Lines(logs) {
		if !strings.Contains(line, " alert="+alertDefaultOpened+" ") {
			continue
		}
		_, key, _ := strings.Cut(line, " setting=")
		key, _, _ = strings.Cut(strings.TrimSpace(key), " ")
		alerts[key] = line
	}
	opened := s.Opened()
	if len(alerts) != len(opened) {
		t.Errorf("%d alerts for %d opened settings: %q", len(alerts), len(opened), logs)
	}
	for _, o := range opened {
		line, ok := alerts[o.Key]
		switch {
		case !ok:
			t.Errorf("no alert names %s", o.Key)
		case !strings.Contains(line, "level=INFO"):
			t.Errorf("the alert of %s is %q, want level INFO", o.Key, line)
		case o.Mirror != "" && !strings.Contains(line, " mirror="+o.Mirror):
			t.Errorf("the alert of %s is %q, want the mirror %s", o.Key, line, o.Mirror)
		}
	}
	if _, ok := alerts["user.tls"]; !ok {
		t.Errorf("no alert for the port behind a proxy: %q", logs)
	}
}

func TestAuditOpenersWritesAllOrNothing(t *testing.T) {
	t.Parallel()
	n := openNode(t)
	n.settings().Repository.TLS = config.TLSOff
	// The second entry cannot enter the audit log, so the first one is not written either.
	n.settings().Policy.ApproveOwnRequest = new(true)
	n.settings().Policy.ApproveOwnRequestReason = "line one\nline two"
	n.settings().Policy.ApproveOwnRequestOwner = "alice"
	ctx := context.Background()
	log, err := audit.New(ctx, n.st, n.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.openAlerts(log); err != nil {
		t.Fatal(err)
	}
	if err := n.auditOpeners(ctx, log); err == nil || !strings.Contains(err.Error(), "policy.approve_own_request") {
		t.Errorf("auditOpeners = %v, want the error of the second opener", err)
	}
	page, err := log.Query(ctx, audit.Filter{}, audit.Cursor{}, 0)
	if err != nil || len(page.Entries) != 0 {
		t.Errorf("entries = %+v, %v; want none", page.Entries, err)
	}
}
