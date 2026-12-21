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
	// Types holds, for a setting of one mirror, the package type of the mirror it was saved for. A setting without
	// one applies to the mirror of its name.
	Types map[string]string
	// Namespaces holds the private namespaces of each package type.
	Namespaces map[string][]string
	// MirrorRows holds the rows of the mirrors that the admin API added, by key path, each value as the JSON of its
	// row. LoadStored does not read them: the caller adds those mirrors to the settings it returns.
	MirrorRows map[string]string
}

// noFile is the content that stands for the built-in defaults: a file with only its version.
var noFile = []byte("version = 1\n")

// LoadStored reads a config file as Load does, with the settings and the private namespaces of st added: each key
// the file does not set takes its value from st, and each namespace is added to the namespaces of its package type.
// Every check of Load then runs on the whole, so the settings in force never break a rule of the config reference.
// data nil stands for the built-in defaults, without a file.
//
// The file wins: a key the file sets keeps the value of the file. With database.ignore_settings the file is the
// whole truth and st is not read. A setting of a mirror that is not in force, or that the file now defines with
// another package type, is left out with a warning (see mirrorOf). A setting that mirror cannot apply, such as one
// in a start setting or in an unknown key, is an error that names its key and how to start anyway, so a start or a
// change never runs with a part of the settings.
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
	var left ErrorList
	fileNS := map[string][]string{}
	if !ignoresSettings(doc) {
		fileNS = namespacesOf(doc)
		if inserted, left, err = addStored(doc, st); err != nil {
			return nil, err
		}
	}
	s, err := loadDoc(name, doc)
	if err != nil {
		return nil, err
	}
	s.warnings = append(s.warnings, left...)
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

// Hints of a setting of the database that stops the start. A key that the file sets is not read from the
// database, and database.ignore_settings lets mirror start without the database, so that updateSettings can remove
// the row.
const (
	hintUnknown = ". Set database.ignore_settings = true in the config file to start without the settings of the " +
		"database."
	hintRemove = ". Set the key in the config file, which wins over the database, or set database.ignore_settings " +
		"= true in the config file and remove the setting with updateSettings (value null)."
)

// addStored adds the settings and namespaces of st to doc and returns the paths of the keys it added, and a warning
// for each mirror whose settings it left out (see mirrorOf).
func addStored(doc *Document, st Stored) ([]string, ErrorList, error) {
	var inserted []string
	var errs, warnings ErrorList
	fail := func(key, msg, hint string) {
		errs = append(errs, &Error{File: doc.name, Msg: "the database holds the setting " + key + ", which " + msg +
			hint})
	}
	// The mirrors are judged by the file alone, before a setting adds to its tables.
	left := leftOut(doc, st)
	for _, path := range sortedKeys(st.Settings) {
		k, err := ParseKey(path)
		switch {
		case err != nil:
			fail(fmt.Sprintf("%q", path), "names no key of the config reference", hintUnknown)
			continue
		case fileSets(doc, k.Names):
			// The file wins, so the row is not read.
			continue
		case !Storable(k):
			fail(path, "only the config file can set", hintRemove)
			continue
		}
		if _, ok := left[path]; ok {
			continue
		}
		v, err := storedValue(st.Settings[path])
		if err != nil {
			fail(path, "has a value that cannot be read", hintRemove)
			continue
		}
		added, err := insert(doc, k.Names, v)
		switch {
		case err != nil:
			fail(path, "does not fit the tables of the config file", hintRemove)
		case added:
			inserted = append(inserted, path)
		}
	}
	byMirror := map[string]string{}
	for path, why := range left {
		k, _ := ParseKey(path)
		byMirror[k.Names[1]] = why
	}
	for _, name := range sortedKeys(byMirror) {
		warnings = append(warnings, &Error{File: doc.name, Msg: "warning: the database holds settings of the mirror " +
			name + ", which " + byMirror[name] + ", so they are not applied. Remove them with updateSettings " +
			"(value null) if they are not needed."})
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
		return nil, nil, errs
	}
	return inserted, warnings, nil
}

// leftOut returns the settings of mirrors that st holds and that are left out, by key path, each with the reason of
// mirrorOf.
func leftOut(doc *Document, st Stored) map[string]string {
	out := map[string]string{}
	for path := range st.Settings {
		k, err := ParseKey(path)
		if err != nil || k.Names[0] != "mirrors" {
			continue
		}
		if why := mirrorOf(doc, k.Names[1], st.Types[path], st); why != "" {
			out[path] = why
		}
	}
	return out
}

// fileSets reports whether doc holds a value at names.
func fileSets(doc *Document, names []string) bool {
	t := doc.root
	for _, name := range names[:len(names)-1] {
		e := t.entries[name]
		if e == nil || e.val.kind != kindTable {
			return false
		}
		t = e.val.table
	}
	return t.entries[names[len(names)-1]] != nil
}

// mirrorOf returns why a setting of the database of the mirror name, saved for a mirror of the package type typ, is
// left out, or "" when it applies. A setting of a mirror applies only to the mirror of that name in force: one of
// the file, or one that the database defines with its type. A mirror that neither defines is not in force; its
// settings stay and are in force again when it comes back. A mirror in force of another package type than the
// setting was saved for is another mirror, and does not get the settings of the old one. typ "" is a setting of an
// earlier version, which applies to the mirror of its name.
func mirrorOf(doc *Document, name, typ string, st Stored) string {
	inForce, ok := typeOf(doc, name, st)
	switch {
	case !ok:
		return "is not in force"
	case typ != "" && typ != inForce:
		return "is now of another package type than the settings were saved for"
	}
	return ""
}

// typeOf returns the package type of the mirror name in force: that of the file, else the one that the database
// defines. It reports false for a mirror that neither defines.
func typeOf(doc *Document, name string, st Stored) (string, bool) {
	if mirrors := doc.root.entries["mirrors"]; mirrors != nil && mirrors.val.kind == kindTable {
		if e := mirrors.val.table.entries[name]; e != nil && e.val.kind == kindTable {
			typ := e.val.table.entries["type"]
			if typ == nil || typ.val.kind != kindString {
				// The loader names the missing or broken type.
				return "", true
			}
			return typ.val.str, true
		}
	}
	text, ok := st.Settings["mirrors."+quoteKey(name)+".type"]
	if !ok {
		return "", false
	}
	v, err := storedValue(text)
	if err != nil || v.kind != kindString {
		return "", true
	}
	return v.str, true
}

// Storable reports whether a setting of the database can set the key k: an agreed setting that is no path on the
// host, no secret reference, and no list that is merged by entry.
func Storable(k Key) bool {
	return k.Kind == KindAgreed && k.Type != TypePath && k.Type != TypeSecret && k.Type != TypeEntries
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

// CacheMode returns the cache.mode in force for the mirror name: that of the mirror, else the global one; "" for a
// mirror that s does not hold. A package type has no cache.mode.
func (s *Settings) CacheMode(name string) string {
	m := s.Mirrors[name]
	if m == nil {
		return ""
	}
	return firstNonEmpty(m.Cache.Mode, s.Cache.Mode)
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
