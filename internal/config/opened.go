// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"strconv"
	"time"
)

// Opened is one setting in force that opens a strict default: the path of the key as `mirror config show` prints
// it, its value as the file writes it, and its reason and owner. Mirror names the mirror of a setting of one mirror.
// A port in plain HTTP or behind a proxy has no reason and no owner: the config file has no keys for them
// (decision 0019). A [[malware_releases]] entry has no value; Package, Version, and Expires name what it releases
// until when.
type Opened struct {
	Key     string
	Value   string
	Reason  string
	Owner   string
	Mirror  string
	Package string
	Version string
	Expires time.Time
}

// opening is one key of a table that can open a strict default: whether the table opens it, its value as the file
// writes it, and the fields of its reason and owner, which the loader fills. A port has no such fields.
type opening struct {
	key           string
	open          bool
	value         string
	reason, owner *string
}

// textOf returns the value of a reason or an owner field, or "" for a key without one.
func textOf(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func openingKeys(list []opening) []string {
	keys := make([]string, len(list))
	for i, o := range list {
		keys[i] = o.key
	}
	return keys
}

// openings lists the keys of a [policy] table that open a strict default (decisions 0029 and 0044). The loader asks
// a reason and an owner for each key here, and mirror writes each one that is open to the audit log at every start.
// Call it after the keys are read: open is taken at the call.
func (p *Policy) openings() []opening {
	on := func(b *bool) bool { return b != nil && *b }
	return []opening{
		{"dry_run_until", p.DryRunUntil != nil && p.DryRunUntil.Never, quoteString("never"), &p.DryRunUntilReason,
			&p.DryRunUntilOwner},
		{"serve_private_namespaces", len(p.ServePrivateNamespaces) > 0,
			formatList(p.ServePrivateNamespaces, func(s string) string { return s }),
			&p.ServePrivateNamespacesReason, &p.ServePrivateNamespacesOwner},
		{"allow_malware_release", on(p.AllowMalwareRelease), "true", &p.AllowMalwareReleaseReason,
			&p.AllowMalwareReleaseOwner},
		{"approve_own_request", on(p.ApproveOwnRequest), "true", &p.ApproveOwnRequestReason,
			&p.ApproveOwnRequestOwner},
		{"external_sources", p.ExternalSources == "allow", quoteString("allow"), &p.ExternalSourcesReason,
			&p.ExternalSourcesOwner},
	}
}

// openings lists the keys of a [mirrors.<name>] table that open a strict default (decisions 0029 and 0045).
func (m *Mirror) openings() []opening {
	return []opening{
		{"pull_without_token", m.PullWithoutToken, "true", &m.PullWithoutTokenReason, &m.PullWithoutTokenOwner},
		{"upstream_private_host", m.UpstreamPrivateHost != "", quoteString(m.UpstreamPrivateHost),
			&m.UpstreamPrivateHostReason, &m.UpstreamPrivateHostOwner},
		{"upstream_plain_http", m.UpstreamPlainHTTP, "true", &m.UpstreamPlainHTTPReason, &m.UpstreamPlainHTTPOwner},
		{"upstream_file_hosts", len(m.UpstreamFileHosts) > 0,
			formatList(m.UpstreamFileHosts, func(s string) string { return s }),
			&m.UpstreamFileHostsReason, &m.UpstreamFileHostsOwner},
		{"upstream_token_servers", len(m.UpstreamTokenServers) > 0,
			formatList(m.UpstreamTokenServers, func(s string) string { return s }),
			&m.UpstreamTokenServersReason, &m.UpstreamTokenServersOwner},
	}
}

// openings lists the keys of [oidc] that open a strict default (decision 0029).
func (o *OIDC) openings() []opening {
	return []opening{
		{"private_host", o.PrivateHost != "", quoteString(o.PrivateHost), &o.PrivateHostReason, &o.PrivateHostOwner},
	}
}

// openings lists the keys of a port that open a strict default (decision 0019): plain HTTP, and a reverse proxy
// that ends TLS and writes the client address that the audit log records.
func (l *Listener) openings() []opening {
	return []opening{{"tls", l.TLS == TLSOff || l.TLS == TLSProxy, quoteString(string(l.TLS)), nil, nil}}
}

// port is a port of mirror with its name, and whether it has a listener.
type port struct {
	name   string
	ln     *Listener
	opened bool
}

func (s *Settings) ports() []port {
	return []port{{"repository", &s.Repository.Listener, true}, {"user", &s.User.Listener, s.User.Opened()},
		{"admin", &s.Admin.Listener, s.Admin.Opened()}}
}

// Opened returns every setting in force that opens a strict default: plain HTTP or a proxy on a port that is
// opened, each key of the openings of a policy level, a mirror, and [oidc], and each [[malware_releases]] entry, the
// strongest of them, also after it expired. mirror writes each to the audit log at every start.
func (s *Settings) Opened() []Opened {
	var out []Opened
	add := func(path, mirror string, list []opening) {
		for _, o := range list {
			if o.open {
				out = append(out, Opened{Key: path + "." + o.key, Value: o.value, Reason: textOf(o.reason),
					Owner: textOf(o.owner), Mirror: mirror})
			}
		}
	}
	for _, p := range s.ports() {
		if p.opened {
			add(p.name, "", p.ln.openings())
		}
	}
	add("policy", "", s.Policy.openings())
	for _, t := range sortedKeys(s.Types) {
		add("types."+t+".policy", "", s.Types[t].Policy.openings())
	}
	for _, name := range sortedKeys(s.Mirrors) {
		m := s.Mirrors[name]
		add("mirrors."+name, name, m.openings())
		add("mirrors."+name+".policy", name, m.Policy.openings())
	}
	add("oidc", "", s.OIDC.openings())
	for i, e := range s.MalwareReleases {
		out = append(out, Opened{Key: "malware_releases[" + strconv.Itoa(i) + "]", Reason: e.Reason, Owner: e.Owner,
			Mirror: e.Mirror, Package: e.Package, Version: e.Version, Expires: e.Expires})
	}
	return out
}

// openedEntry is an entry of Settings.Opened without its reason and owner: a change of one of these fields opens
// the default anew, and raises the alert default-opened again (decision 0029).
type openedEntry struct {
	key, value, mirror, pkg, version, expires string
}

func entryOf(o Opened) openedEntry {
	var expires string
	if !o.Expires.IsZero() {
		expires = o.Expires.UTC().Format(time.RFC3339Nano)
	}
	return openedEntry{o.Key, o.Value, o.Mirror, o.Package, o.Version, expires}
}

// NewlyOpened returns the entries of next.Opened that old does not have with the same key, value, mirror, package,
// version, and end: a replaced malware release, a wider list of a setting, or a port from tls = "proxy" to "off".
// A reload and a change through the admin API write an audit log entry for each and raise the alert
// default-opened (docs/concepts/07-configuration.md).
func NewlyOpened(old, next *Settings) []Opened {
	before := map[openedEntry]bool{}
	for _, o := range old.Opened() {
		before[entryOf(o)] = true
	}
	var out []Opened
	for _, o := range next.Opened() {
		if !before[entryOf(o)] {
			out = append(out, o)
		}
	}
	return out
}
