// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

// Opened is one setting in force that opens a strict default: the path of the key as `mirror config show` prints
// it, its value as the file writes it, and its reason and owner. Mirror names the mirror of a setting of one mirror.
// A port in plain HTTP has no reason and no owner: the config file has no keys for them (decision 0019).
type Opened struct {
	Key    string
	Value  string
	Reason string
	Owner  string
	Mirror string
}

// opening is one key of a table that can open a strict default: whether the table opens it, its value as the file
// writes it, and its reason and owner.
type opening struct {
	key           string
	open          bool
	value         string
	reason, owner string
}

func openingKeys(list []opening) []string {
	keys := make([]string, len(list))
	for i, o := range list {
		keys[i] = o.key
	}
	return keys
}

// openings lists the keys of a [policy] table that open a strict default (decisions 0029 and 0044). A key added
// here is asked for its reason and owner by the loader and is written to the audit log at every start.
func (p *Policy) openings() []opening {
	on := func(b *bool) bool { return b != nil && *b }
	return []opening{
		{"dry_run_until", p.DryRunUntil != nil && p.DryRunUntil.Never, quoteString("never"), p.DryRunUntilReason,
			p.DryRunUntilOwner},
		{"serve_private_namespaces", len(p.ServePrivateNamespaces) > 0,
			formatList(p.ServePrivateNamespaces, func(s string) string { return s }),
			p.ServePrivateNamespacesReason, p.ServePrivateNamespacesOwner},
		{"allow_malware_release", on(p.AllowMalwareRelease), "true", p.AllowMalwareReleaseReason,
			p.AllowMalwareReleaseOwner},
		{"approve_own_request", on(p.ApproveOwnRequest), "true", p.ApproveOwnRequestReason, p.ApproveOwnRequestOwner},
		{"external_sources", p.ExternalSources == "allow", quoteString("allow"), p.ExternalSourcesReason,
			p.ExternalSourcesOwner},
	}
}

// openings lists the keys of a [mirrors.<name>] table that open a strict default (decisions 0029 and 0045).
func (m *Mirror) openings() []opening {
	return []opening{
		{"pull_without_token", m.PullWithoutToken, "true", m.PullWithoutTokenReason, m.PullWithoutTokenOwner},
		{"upstream_private_host", m.UpstreamPrivateHost != "", quoteString(m.UpstreamPrivateHost),
			m.UpstreamPrivateHostReason, m.UpstreamPrivateHostOwner},
		{"upstream_plain_http", m.UpstreamPlainHTTP, "true", m.UpstreamPlainHTTPReason, m.UpstreamPlainHTTPOwner},
		{"upstream_file_hosts", len(m.UpstreamFileHosts) > 0,
			formatList(m.UpstreamFileHosts, func(s string) string { return s }),
			m.UpstreamFileHostsReason, m.UpstreamFileHostsOwner},
	}
}

// openings lists the keys of [oidc] that open a strict default (decision 0029).
func (o *OIDC) openings() []opening {
	return []opening{
		{"private_host", o.PrivateHost != "", quoteString(o.PrivateHost), o.PrivateHostReason, o.PrivateHostOwner},
	}
}

// openings lists the keys of a port that open a strict default: plain HTTP (decision 0019).
func (l *Listener) openings() []opening {
	return []opening{{"tls", l.TLS == TLSOff, quoteString(string(TLSOff)), "", ""}}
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

// Opened returns every setting in force that opens a strict default: plain HTTP on a port that is opened, and each
// key of the openings of a policy level, a mirror, and [oidc]. mirror writes each to the audit log at every start.
func (s *Settings) Opened() []Opened {
	var out []Opened
	add := func(path, mirror string, list []opening) {
		for _, o := range list {
			if o.open {
				out = append(out, Opened{Key: path + "." + o.key, Value: o.value, Reason: o.reason, Owner: o.owner,
					Mirror: mirror})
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
	return out
}
