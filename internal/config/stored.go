// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"slices"
)

// Stored is the agreed state of the database that adds to the config file (docs/concepts/07-configuration.md,
// "Which value wins"): the settings that the admin API saved, and the private namespaces it declared.
type Stored struct {
	// Settings holds the value of each key path as the config file writes it, such as "7d" in quotes, true, or a
	// list in brackets.
	Settings map[string]string
	// Namespaces holds the private namespaces of each package type.
	Namespaces map[string][]string
}

// noFile is the content that stands for the built-in defaults: a file with only its version.
var noFile = []byte("version = 1\n")

// LoadStored reads a config file as Load does, with the settings and the private namespaces of st added: each key
// the file does not set takes its value from st, and each namespace is added to the namespaces of its package type.
// Every check of Load then runs on the whole, so the settings in force never break a rule of the config reference.
// data nil stands for the built-in defaults, without a file.
//
// The file wins: a key the file sets keeps the value of the file. With database.ignore_settings the file is the
// whole truth and st is not read. A setting of a mirror that neither the file nor st defines (no type) is left out
// and kept: it is in force again when a mirror of that name comes back, as an entry of the database is. A setting
// that mirror cannot apply, such as one in a start setting or in an unknown key, is an error and names its key, so
// a start or a change never runs with a part of the settings.
func LoadStored(name string, data []byte, st Stored) (*Settings, error) {
	text := data
	if data == nil {
		text = noFile
	}
	doc, err := Parse(name, text)
	if err != nil {
		return nil, err
	}
	var inserted []string
	fileNS := map[string][]string{}
	if !ignoresSettings(doc) {
		fileNS = namespacesOf(doc)
		if inserted, err = addStored(doc, st); err != nil {
			return nil, err
		}
	}
	s, err := loadDoc(name, doc)
	if err != nil {
		return nil, err
	}
	if data == nil {
		delete(s.origin, "version")
	}
	s.stored, s.storedNS = map[string]bool{}, map[string]map[string]bool{}
	for typ, list := range st.Namespaces {
		if ignoresSettings(doc) {
			break
		}
		s.storedNS[typ] = map[string]bool{}
		for _, ns := range list {
			if !slices.Contains(fileNS[typ], ns) {
				s.storedNS[typ][ns] = true
			}
		}
	}
	for _, path := range inserted {
		delete(s.origin, path)
		s.stored[path] = true
	}
	return s, nil
}

// ignoresSettings reports whether the file sets database.ignore_settings = true.
func ignoresSettings(doc *Document) bool {
	db := doc.root.entries["database"]
	if db == nil || db.val.kind != kindTable {
		return false
	}
	e := db.val.table.entries["ignore_settings"]
	return e != nil && e.val.kind == kindBool && e.val.flag
}

// addStored adds the settings and namespaces of st to doc and returns the paths of the keys it added.
func addStored(doc *Document, st Stored) ([]string, error) {
	var inserted []string
	var errs ErrorList
	fail := func(key, msg string) {
		errs = append(errs, &Error{File: doc.name, Msg: "the database holds the setting " + key + ", which " + msg +
			". Remove it with updateSettings, or set the key in the config file."})
	}
	keys := make([]string, 0, len(st.Settings))
	for k := range st.Settings {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, path := range keys {
		k, err := ParseKey(path)
		switch {
		case err != nil:
			fail(fmt.Sprintf("%q", path), "names no key of the config reference")
			continue
		case !Storable(k):
			fail(path, "only the config file can set")
			continue
		case dormant(doc, k, st):
			continue
		}
		v, err := storedValue(st.Settings[path])
		if err != nil {
			fail(path, "has a value that cannot be read")
			continue
		}
		added, err := insert(doc, k.Names, v)
		switch {
		case err != nil:
			fail(path, "does not fit the tables of the config file")
		case added:
			inserted = append(inserted, path)
		}
	}
	for _, typ := range sortedKeys(st.Namespaces) {
		added, err := addNamespaces(doc, typ, st.Namespaces[typ])
		switch {
		case err != nil:
			errs = append(errs, &Error{File: doc.name, Msg: "the database holds a private namespace of " + typ +
				" that does not fit the config file. Remove it with deletePrivateNamespace."})
		case added:
			// A list of the file with namespaces of the database added stays a key of the file.
			inserted = append(inserted, "types."+quoteKey(typ)+".private_namespaces")
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return inserted, nil
}

// Storable reports whether a setting of the database can set the key k: an agreed setting that is no path on the
// host, no secret reference, and no list that is merged by entry.
func Storable(k Key) bool {
	return k.Kind == KindAgreed && k.Type != TypePath && k.Type != TypeSecret && k.Type != TypeEntries
}

// dormant reports whether k is a key of a mirror that neither the file nor st defines.
func dormant(doc *Document, k Key, st Stored) bool {
	if k.Names[0] != "mirrors" {
		return false
	}
	if _, ok := st.Settings["mirrors."+quoteKey(k.Names[1])+".type"]; ok {
		return false
	}
	mirrors := doc.root.entries["mirrors"]
	return mirrors == nil || mirrors.val.kind != kindTable || mirrors.val.table.entries[k.Names[1]] == nil
}

// storedValue reads the value of a setting as the config file writes it.
func storedValue(text string) (value, error) {
	doc, err := parse("value", []byte("v = "+text+"\n"), defaultLimits)
	if err != nil {
		return value{}, err
	}
	v := doc.root.entries["v"].val
	// The value has no place in the config file: a finding about it names the key and no line.
	v.pos = Pos{}
	return v, nil
}

// insert adds the value v at names to doc and reports whether it did: a key the file sets already keeps its value.
// A table on the way that does not exist is added. A name on the way that holds a value or a list of tables is an
// error.
func insert(doc *Document, names []string, v value) (bool, error) {
	t := doc.root
	for i, name := range names[:len(names)-1] {
		e := t.entries[name]
		if e == nil {
			sub := newTable(doc.name, names[:i+1], Pos{})
			sub.defined = true
			t.add(&entry{key: name, val: value{kind: kindTable, table: sub}})
			t = sub
			continue
		}
		if e.val.kind != kindTable {
			return false, fmt.Errorf("%s is not a table", name)
		}
		t = e.val.table
	}
	last := names[len(names)-1]
	if t.entries[last] != nil {
		return false, nil
	}
	t.add(&entry{key: last, val: v})
	return true, nil
}

// addNamespaces adds the namespaces list to types.<typ>.private_namespaces of doc, after those of the file. A
// namespace that the file holds is not added twice: the entry of the file counts.
// It reports whether the file has no such list, so that the list is the one of the database.
func addNamespaces(doc *Document, typ string, list []string) (bool, error) {
	added, err := insert(doc, []string{"types", typ, "private_namespaces"},
		value{kind: kindList, list: slices.Clone(list)})
	if err != nil || added {
		return added, err
	}
	e := doc.root.entries["types"].val.table.entries[typ].val.table.entries["private_namespaces"]
	if e.val.kind != kindList {
		return false, fmt.Errorf("types.%s.private_namespaces is not a list", typ)
	}
	for _, ns := range list {
		if !slices.Contains(e.val.list, ns) {
			e.val.list = append(e.val.list, ns)
		}
	}
	return false, nil
}

// CacheMode returns the cache.mode in force for the mirror name: that of the mirror, else that of its package type,
// else the global one; "" for a mirror that s does not hold.
func (s *Settings) CacheMode(name string) string {
	m := s.Mirrors[name]
	if m == nil {
		return ""
	}
	typeMode := ""
	if ts := s.Types[m.Type]; ts != nil {
		typeMode = ts.Cache.Mode
	}
	return firstNonEmpty(m.Cache.Mode, typeMode, s.Cache.Mode)
}

// namespacesOf returns the private namespaces that the file declares, by package type.
func namespacesOf(doc *Document) map[string][]string {
	out := map[string][]string{}
	types := doc.root.entries["types"]
	if types == nil || types.val.kind != kindTable {
		return out
	}
	for typ, e := range types.val.table.entries {
		if e.val.kind != kindTable {
			continue
		}
		if ns := e.val.table.entries["private_namespaces"]; ns != nil && ns.val.kind == kindList {
			out[typ] = slices.Clone(ns.val.list)
		}
	}
	return out
}

// FileNamespaces returns the private namespaces of the package type typ that the config file declares: those in
// force without the ones that only the database adds.
func (s *Settings) FileNamespaces(typ string) []string {
	ts := s.Types[typ]
	if ts == nil {
		return nil
	}
	var out []string
	for _, ns := range ts.PrivateNamespaces {
		if !s.storedNS[typ][ns] {
			out = append(out, ns)
		}
	}
	return out
}

// PolicyAt returns the [policy] table of a level, named by the names of a key path before "policy": none for the
// global table, types.<type>, mirrors.<name>, or mirrors.<name>.packages.<package>. It returns nil for a level that
// s does not hold.
func (s *Settings) PolicyAt(level []string) *Policy {
	switch {
	case len(level) == 0:
		return &s.Policy
	case len(level) == 2 && level[0] == "types":
		if ts := s.Types[level[1]]; ts != nil {
			return &ts.Policy
		}
	case len(level) >= 2 && level[0] == "mirrors":
		m := s.Mirrors[level[1]]
		if m == nil {
			return nil
		}
		if len(level) == 2 {
			return &m.Policy
		}
		if len(level) == 4 && level[2] == "packages" {
			return m.Packages[level[3]]
		}
	}
	return nil
}
