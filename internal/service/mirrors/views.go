// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
)

// The sources and levels of an effective value (SettingSource and Level of api/openapi.yaml).
const (
	sourceDefault  = "default"
	sourceFile     = "file"
	sourceDatabase = "database"
	levelGlobal    = "global"
	levelType      = "type"
	levelMirror    = "mirror"
)

// View is a mirror as a client and the user web UI see it (Mirror of api/openapi.yaml): no upstream address, user,
// private host, CA, file hosts, owner, or reason.
type View struct {
	Name             string        `json:"name"`
	Type             string        `json:"type"`
	Path             string        `json:"path"`
	PullWithoutToken bool          `json:"pull_without_token"`
	UpstreamState    UpstreamState `json:"upstream_state"`
	Policy           PolicyView    `json:"policy"`
}

// UpstreamState is the last fetch from the upstream on this node (UpstreamState of api/openapi.yaml), node state.
type UpstreamState struct {
	State       string `json:"state"`
	LastFetchAt string `json:"last_fetch_at,omitempty"`
	Since       string `json:"since,omitempty"`
}

// The states of an upstream: the last fetch of this node was served, this node sent none, or it failed.
const (
	stateOK          = "ok"
	stateNoRequest   = "no-request"
	stateUnavailable = "upstream-unavailable"
)

// upstreamState is the state of the upstream of the mirror name on this node. last_fetch_at is the last fetch that
// was served, so it stays while the upstream is down.
func (o *Ops) upstreamState(name string) UpstreamState {
	f, sent := o.api.UpstreamFetch(name)
	out := UpstreamState{State: stateNoRequest}
	if !sent {
		return out
	}
	out.State = stateOK
	if !f.OK {
		out.State, out.Since = stateUnavailable, timeText(f.Since)
	}
	if !f.Last.IsZero() {
		out.LastFetchAt = timeText(f.Last)
	}
	return out
}

// timeText is a time of an answer, in UTC.
func timeText(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// PolicyView is the effective policy of a mirror without levels, reasons, and owners (PolicyView of
// api/openapi.yaml).
type PolicyView struct {
	Cooldown        string `json:"cooldown"`
	DryRun          bool   `json:"dry_run"`
	DryRunUntil     string `json:"dry_run_until,omitempty"`
	InstallScripts  string `json:"install_scripts"`
	ExternalSources string `json:"external_sources,omitempty"`
}

// EffectiveValue is one value in force with its source and level (EffectiveValue of api/openapi.yaml).
type EffectiveValue struct {
	Value  any    `json:"value"`
	Source string `json:"source"`
	Level  string `json:"level"`
}

// ConfigView is every key of a mirror (MirrorConfig of api/openapi.yaml). A secret is never in it: the field
// upstream_secret_set says whether one is set. The routes write it as it is, so its ETag is the sha256 of the answer
// without etag (docs/concepts/08-api.md, "Changes").
type ConfigView struct {
	Name                      string                    `json:"name"`
	Type                      string                    `json:"type"`
	Upstream                  string                    `json:"upstream"`
	UpstreamAuth              string                    `json:"upstream_auth"`
	UpstreamUser              string                    `json:"upstream_user,omitempty"`
	UpstreamSecretSet         bool                      `json:"upstream_secret_set"`
	UpstreamPrivateHost       string                    `json:"upstream_private_host,omitempty"`
	UpstreamCAFile            string                    `json:"upstream_ca_file,omitempty"`
	UpstreamCAPEM             string                    `json:"upstream_ca_pem,omitempty"`
	UpstreamPlainHTTP         bool                      `json:"upstream_plain_http"`
	UpstreamFileHosts         []string                  `json:"upstream_file_hosts"`
	PullWithoutToken          bool                      `json:"pull_without_token"`
	UpstreamPrivateHostReason string                    `json:"upstream_private_host_reason,omitempty"`
	UpstreamPrivateHostOwner  string                    `json:"upstream_private_host_owner,omitempty"`
	UpstreamPlainHTTPReason   string                    `json:"upstream_plain_http_reason,omitempty"`
	UpstreamPlainHTTPOwner    string                    `json:"upstream_plain_http_owner,omitempty"`
	UpstreamFileHostsReason   string                    `json:"upstream_file_hosts_reason,omitempty"`
	UpstreamFileHostsOwner    string                    `json:"upstream_file_hosts_owner,omitempty"`
	PullWithoutTokenReason    string                    `json:"pull_without_token_reason,omitempty"`
	PullWithoutTokenOwner     string                    `json:"pull_without_token_owner,omitempty"`
	Path                      string                    `json:"path"`
	FromFile                  []string                  `json:"from_file"`
	Policy                    map[string]EffectiveValue `json:"policy"`
	Cache                     map[string]EffectiveValue `json:"cache"`
	ETag                      string                    `json:"etag,omitempty"`
}

// pathOf is the path of a mirror on the repository port. An OCI client starts at /v2/, so an OCI mirror is below it
// (decision 0079).
func pathOf(m *config.Mirror, name string) string {
	if m.Type == "oci" {
		return "/v2/" + name + "/"
	}
	return "/" + m.Type + "/" + name + "/"
}

// view returns the mirror name of s as a client sees it.
func (o *Ops) view(s *config.Settings, name string, m *config.Mirror) View {
	l := levelsOf(s, name, m)
	p := PolicyView{InstallScripts: config.DefaultInstallScripts}
	if v, ok := l.cooldown(); ok {
		p.Cooldown = v.Value.(string)
	}
	dry := l.dryRun()
	p.DryRun = dry.Value.(bool)
	if v, ok := l.dryRunUntil(); ok {
		p.DryRunUntil = v.Value.(string)
	}
	if v, ok := l.installScripts(); ok {
		p.InstallScripts = v.Value.(string)
	}
	if v, ok := l.externalSources(); ok {
		p.ExternalSources = v.Value.(string)
	}
	return View{Name: name, Type: m.Type, Path: pathOf(m, name), PullWithoutToken: m.PullWithoutToken,
		UpstreamState: o.upstreamState(name), Policy: p}
}

// configView returns every key of the mirror name of s, with its ETag.
func configView(s *config.Settings, name string, m *config.Mirror) ConfigView {
	v := ConfigView{Name: name, Type: m.Type, Upstream: m.Upstream, UpstreamAuth: m.UpstreamAuth,
		UpstreamUser: m.UpstreamUser, UpstreamSecretSet: m.UpstreamSecret.Kind != "",
		UpstreamPrivateHost: m.UpstreamPrivateHost, UpstreamCAFile: m.UpstreamCAFile, UpstreamCAPEM: m.UpstreamCAPEM,
		UpstreamPlainHTTP: m.UpstreamPlainHTTP, UpstreamFileHosts: slices.Clone(m.UpstreamFileHosts),
		PullWithoutToken:          m.PullWithoutToken,
		UpstreamPrivateHostReason: m.UpstreamPrivateHostReason, UpstreamPrivateHostOwner: m.UpstreamPrivateHostOwner,
		UpstreamPlainHTTPReason: m.UpstreamPlainHTTPReason, UpstreamPlainHTTPOwner: m.UpstreamPlainHTTPOwner,
		UpstreamFileHostsReason: m.UpstreamFileHostsReason, UpstreamFileHostsOwner: m.UpstreamFileHostsOwner,
		PullWithoutTokenReason: m.PullWithoutTokenReason, PullWithoutTokenOwner: m.PullWithoutTokenOwner,
		Path: pathOf(m, name), FromFile: fromFile(s, name, m), Policy: levelsOf(s, name, m).policy(),
		Cache: cacheOf(s, name, m)}
	if v.UpstreamAuth == "" {
		v.UpstreamAuth = "none"
	}
	if v.UpstreamFileHosts == nil {
		v.UpstreamFileHosts = []string{}
	}
	v.ETag = etag(v)
	return v
}

// fromFile lists the keys of the mirror that the config file sets: none for a mirror of the database.
func fromFile(s *config.Settings, name string, m *config.Mirror) []string {
	out := []string{}
	if m.Database {
		return out
	}
	for _, list := range []struct {
		table string
		keys  []string
	}{{"", append(slices.Clone(topKeys), "upstream_secret", "upstream_ca_file")}, {"policy.", policyKeys},
		{"cache.", cacheKeys}} {
		for _, k := range list.keys {
			if s.FromFile(prefix(name) + list.table + k) {
				out = append(out, list.table+k)
			}
		}
	}
	return out
}

// etag is the strong entity tag of an answer whose etag member is empty: the first 32 hex digits of the sha256 of
// its JSON, quoted (docs/concepts/08-api.md, "Changes").
func etag(v ConfigView) string {
	v.ETag = ""
	// The view holds strings, bools, lists of strings, and maps of them: it always marshals.
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}
