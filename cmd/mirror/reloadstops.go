// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"slices"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
)

// stopsOf returns what a reload from old to next stops serving, one line each: a port that closes or moves, a web
// UI or an API that turns off, a mirror that is removed or serves another package type, a package type that no
// mirror serves any more, and the end of the sessions of local accounts. Such a reload runs only confirmed
// (docs/concepts/11-host-operation.md, Confirmation).
func stopsOf(old, next *config.Settings) []string {
	var out []string
	webs := map[string][2]*config.WebListener{"user": {&old.User, &next.User}, "admin": {&old.Admin, &next.Admin}}
	for _, name := range []string{"repository", "user", "admin"} {
		before, after := listenerOf(old, name), listenerOf(next, name)
		on := func(s *config.Settings) bool { return name == "repository" || webOf(s, name).Opened() }
		switch {
		case on(old) && !on(next):
			out = append(out, "the "+name+" port closes")
			continue
		case on(old) && (before.Port != after.Port || !slices.Equal(before.Addresses, after.Addresses)):
			out = append(out, fmt.Sprintf("the %s port moves from %s to %s", name, where(before), where(after)))
		}
		if w, ok := webs[name]; ok {
			if w[0].WebUI && !w[1].WebUI {
				out = append(out, name+".web_ui turns off")
			}
			if w[0].API && !w[1].API {
				out = append(out, name+".api turns off")
			}
		}
	}
	out = append(out, mirrorStops(old, next)...)
	if old.Auth.LocalAccounts && !next.Auth.LocalAccounts {
		out = append(out, "auth.local_accounts turns off: the sessions of local accounts end")
	}
	return out
}

// mirrorStops returns the mirrors that a reload removes or gives another package type, and the package types that
// no mirror serves after it.
func mirrorStops(old, next *config.Settings) []string {
	var out []string
	served := map[string]bool{}
	for _, m := range next.Mirrors {
		served[m.Type] = true
	}
	gone := map[string]bool{}
	for _, name := range sortedNames(old.Mirrors) {
		m := old.Mirrors[name]
		after, ok := next.Mirrors[name]
		switch {
		case !ok:
			out = append(out, "mirror "+name+" is removed")
		case after.Type != m.Type:
			out = append(out, "mirror "+name+" serves "+after.Type+" in place of "+m.Type)
		}
		if !served[m.Type] && !gone[m.Type] {
			gone[m.Type] = true
			out = append(out, "no mirror serves the package type "+m.Type)
		}
	}
	return out
}

func listenerOf(s *config.Settings, name string) config.Listener {
	if name == "repository" {
		return s.Repository.Listener
	}
	return webOf(s, name).Listener
}

func webOf(s *config.Settings, name string) *config.WebListener {
	if name == "user" {
		return &s.User
	}
	return &s.Admin
}

// where is the addresses and the port of a listener as a stop names them.
func where(l config.Listener) string {
	return fmt.Sprintf("%v port %d", l.Addresses, l.Port)
}

// covers reports whether every line of stops is in confirmed: the operator confirmed what this reload stops, and
// not the stops of an older file.
func covers(confirmed, stops []string) bool {
	for _, s := range stops {
		if !slices.Contains(confirmed, s) {
			return false
		}
	}
	return true
}

// openedEntry is an entry of config.Settings.Opened without its reason and owner: a reload that changes one of
// these fields opens the default anew, and raises the alert default-opened again (decision 0029).
type openedEntry struct {
	key, value, mirror, pkg, version, expires string
}

func entryOf(o config.Opened) openedEntry {
	var expires string
	if !o.Expires.IsZero() {
		expires = o.Expires.UTC().Format(time.RFC3339Nano)
	}
	return openedEntry{o.Key, o.Value, o.Mirror, o.Package, o.Version, expires}
}

// newlyOpened returns the entries of next.Opened that old does not have with the same key, value, mirror, package,
// version, and end: a replaced malware release, a wider list of a setting, or a port from tls = "proxy" to "off".
func newlyOpened(old, next *config.Settings) []config.Opened {
	before := map[openedEntry]bool{}
	for _, o := range old.Opened() {
		before[entryOf(o)] = true
	}
	var out []config.Opened
	for _, o := range next.Opened() {
		if !before[entryOf(o)] {
			out = append(out, o)
		}
	}
	return out
}
