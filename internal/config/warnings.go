// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// startWarnings records the warnings that mirror logs at every start for a setting that opens a strict default
// (decision 0019, decision 0029).
func (l *loader) startWarnings() {
	for _, p := range []struct {
		name   string
		ln     *Listener
		opened bool
	}{{"repository", &l.s.Repository.Listener, true}, {"user", &l.s.User.Listener, l.s.User.Opened()},
		{"admin", &l.s.Admin.Listener, l.s.Admin.Opened()}} {
		if p.opened && p.ln.TLS == TLSOff {
			l.warn(l.s.origin[p.name+".tls"], p.name+`.tls is "off": tokens, passwords, and session cookies cross the `+
				"network in clear text.")
		}
	}
	public := slices.ContainsFunc(l.s.Repository.Addresses, func(a netip.Addr) bool {
		return !a.IsLoopback()
	})
	for _, name := range sortedKeys(l.s.Mirrors) {
		m := l.s.Mirrors[name]
		p := "mirrors." + name + "."
		if m.UpstreamPlainHTTP {
			l.warn(l.s.origin[p+"upstream_plain_http"], "the mirror "+name+" reaches its upstream over plain HTTP. "+
				"Someone in that network can change the metadata that carries the hashes.")
		}
		if m.PullWithoutToken && public {
			l.warn(l.s.origin[p+"pull_without_token"], "the mirror "+name+" serves pulls without a token on an "+
				"address that is not loopback. The audit log names the address and no person or machine.")
		}
	}
}

// Warnings returns what `mirror config check` and the start report without stopping: a package name with a
// character outside ASCII, a port in plain HTTP, an upstream over plain HTTP, pulls without a token on the network,
// and, at the time now, an exemption or a release that expired and a dry run whose end has passed. They are sorted
// by line.
func (s *Settings) Warnings(now time.Time) ErrorList {
	out := slices.Clone(s.warnings)
	for _, list := range []struct {
		name    string
		entries []Exemption
	}{{"exemption", s.Exemptions}, {"release", s.MalwareReleases}} {
		for _, e := range list.entries {
			if !now.Before(e.Expires) {
				out = append(out, &Error{File: s.file, Pos: e.pos, Msg: fmt.Sprintf("warning: the %s expired at %s "+
					"and has no effect. Remove the entry.", list.name, e.Expires.Format(time.RFC3339))})
			}
		}
	}
	s.eachPolicy(func(path string, p *Policy) {
		if p.DryRunUntil != nil && !p.DryRunUntil.Never && !now.Before(p.DryRunUntil.Time) {
			out = append(out, &Error{File: s.file, Pos: s.origin[path+".dry_run_until"], Msg: "warning: the dry run " +
				"of " + path + " ended at " + p.DryRunUntil.Time.Format(time.RFC3339) + ", and the policy blocks " +
				"again. Remove dry_run and dry_run_until."})
		}
	})
	slices.SortStableFunc(out, func(a, b *Error) int { return cmp.Compare(a.Line, b.Line) })
	return out
}

// eachPolicy calls fn for the global policy and each policy of a package type and a mirror, with its path.
func (s *Settings) eachPolicy(fn func(path string, p *Policy)) {
	fn("policy", &s.Policy)
	for _, t := range sortedKeys(s.Types) {
		fn("types."+t+".policy", &s.Types[t].Policy)
	}
	for _, name := range sortedKeys(s.Mirrors) {
		fn("mirrors."+name+".policy", &s.Mirrors[name].Policy)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}
