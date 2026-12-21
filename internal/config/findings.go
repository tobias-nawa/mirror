// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"slices"
	"strings"
)

// Finding returns a finding at the value of key, named as in FromFile, or for the whole file when the file does not
// set the key. A check that runs outside this package uses it, so that its finding names the line too.
func (s *Settings) Finding(key, msg string) *Error {
	return &Error{File: s.file, Pos: s.origin[key], Msg: msg}
}

// EntryFinding returns a finding at the first entry of the file that applies to the mirror and whose package, or
// with version true whose version, is value: a deny or an allow entry of the mirror or of its package type, an
// exemption or a release for the mirror, the policy table of the package, or a private namespace.
// Without such an entry the finding points to the type line of the mirror. A check outside this package that names a
// package or a version uses it, so that its finding points to the entry to fix.
func (s *Settings) EntryFinding(mirror, value string, version bool, msg string) *Error {
	f := s.Finding("mirrors."+mirror+".type", msg)
	m := s.Mirrors[mirror]
	if m == nil || value == "" {
		return f
	}
	if pos, ok := s.entryPos(mirror, m, value, version); ok {
		f.Pos = pos
	}
	return f
}

// entryPos returns the position of the first entry of EntryFinding.
func (s *Settings) entryPos(mirror string, m *Mirror, value string, version bool) (Pos, bool) {
	matches := func(pkg, ver string) bool { return !version && pkg == value || version && ver == value }
	for _, r := range s.rulesOf(m) {
		if r.pos.Line > 0 && matches(r.Package, r.Version) {
			return r.pos, true
		}
	}
	for _, e := range slices.Concat(s.Exemptions, s.MalwareReleases) {
		if e.Mirror == mirror && e.pos.Line > 0 && matches(e.Package, e.Version) {
			return e.pos, true
		}
	}
	if version {
		return Pos{}, false
	}
	return s.namePos(mirror, m, value)
}

// namePos returns the position of the policy table of the package value, or of a private namespace list that holds
// value.
func (s *Settings) namePos(mirror string, m *Mirror, value string) (Pos, bool) {
	if pos, ok := s.firstUnder("mirrors." + mirror + ".packages." + quoteKey(value) + "."); ok {
		return pos, true
	}
	lists := []struct {
		key  string
		list []string
	}{
		{"mirrors." + mirror + ".policy.serve_private_namespaces", m.Policy.ServePrivateNamespaces},
		{"types." + quoteKey(m.Type) + ".private_namespaces", s.typePolicy(m.Type).namespaces},
	}
	for _, l := range lists {
		if pos, ok := s.origin[l.key]; ok && slices.Contains(l.list, value) {
			return pos, true
		}
	}
	return Pos{}, false
}

// typeLevel holds what the table [types.<type>] adds to a mirror of the type.
type typeLevel struct {
	policy     Policy
	namespaces []string
}

func (s *Settings) typePolicy(typ string) typeLevel {
	ts := s.Types[typ]
	if ts == nil {
		return typeLevel{}
	}
	return typeLevel{policy: ts.Policy, namespaces: ts.PrivateNamespaces}
}

// rulesOf returns the deny and allow entries that apply to a mirror, from the narrowest level to the widest.
func (s *Settings) rulesOf(m *Mirror) []Rule {
	tp := s.typePolicy(m.Type).policy
	return slices.Concat(m.Policy.Deny, m.Policy.Allow, tp.Deny, tp.Allow)
}

// firstUnder returns the first position of a key that the file sets under prefix.
func (s *Settings) firstUnder(prefix string) (Pos, bool) {
	var first Pos
	found := false
	for key, pos := range s.origin {
		if strings.HasPrefix(key, prefix) && (!found || pos.Line < first.Line ||
			pos.Line == first.Line && pos.Column < first.Column) {
			first, found = pos, true
		}
	}
	return first, found
}
