// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"slices"
	"strings"
)

// Keys returns the keys of the table in the order of the file. A table that only a deeper header names, such as
// mirrors in [mirrors.npmjs], is a key too.
func (t *Table) Keys() []string { return slices.Clone(t.order) }

// Has reports whether the table has the key.
func (t *Table) Has(key string) bool { return t.entries[key] != nil }

// Text returns the string of key. ok is false when the key is not set. A value of another type is an error at the
// position of the value that names key; nothing is converted.
func (t *Table) Text(key string) (s string, ok bool, err error) {
	v, ok, err := t.lookup(key, kindString)
	return v.str, ok, err
}

// Int returns the integer of key, as Text does for a string.
func (t *Table) Int(key string) (n int64, ok bool, err error) {
	v, ok, err := t.lookup(key, kindInt)
	return v.num, ok, err
}

// Bool returns the boolean of key, as Text does for a string.
func (t *Table) Bool(key string) (b bool, ok bool, err error) {
	v, ok, err := t.lookup(key, kindBool)
	return v.flag, ok, err
}

// List returns the list of strings of key, as Text does for a string.
func (t *Table) List(key string) (list []string, ok bool, err error) {
	v, ok, err := t.lookup(key, kindList)
	return slices.Clone(v.list), ok, err
}

// Table returns the table of key, from a [table] header, as Text does for a string.
func (t *Table) Table(key string) (sub *Table, ok bool, err error) {
	v, ok, err := t.lookup(key, kindTable)
	return v.table, ok, err
}

// Tables returns the entries of the [[list]] of key in the order of the file, as Text does for a string.
func (t *Table) Tables(key string) (list []*Table, ok bool, err error) {
	v, ok, err := t.lookup(key, kindTables)
	return slices.Clone(v.tables), ok, err
}

func (t *Table) lookup(key string, want kind) (value, bool, error) {
	e := t.entries[key]
	if e == nil {
		return value{}, false, nil
	}
	if e.val.kind != want {
		return value{}, true, t.Errorf(key, "%s is %s and must be %s. %s", quoteKey(key), e.val.kind, want, want.hint())
	}
	return e.val, true, nil
}

// Errorf returns a finding at the value of key, such as a duration that does not parse. When the key is not set, the
// finding is at the header of the table, such as a mirror without upstream.
func (t *Table) Errorf(key string, format string, args ...any) *Error {
	pos := t.pos
	if e := t.entries[key]; e != nil {
		pos = e.val.pos
	}
	return &Error{File: t.file, Pos: pos, Msg: fmt.Sprintf(format, args...)}
}

// CheckKeys returns an ErrorList with one finding for each key of the table that allowed does not name, in the
// order of the file, or nil. Keys are compared exactly: a key in another case is unknown, and the finding names the
// allowed spelling. A finding never repeats a key from the file, which could be a pasted secret; the position
// points to it.
func (t *Table) CheckKeys(allowed ...string) error {
	var errs ErrorList
	for _, k := range t.order {
		if slices.Contains(allowed, k) {
			continue
		}
		msg := "unknown key. Fix the key and start again."
		if i := slices.IndexFunc(allowed, func(a string) bool { return strings.EqualFold(a, k) }); i >= 0 {
			msg = "unknown key. Keys are matched exactly. Write " + quoteKey(allowed[i]) + "."
		}
		errs = append(errs, &Error{File: t.file, Pos: t.entries[k].keyPos, Msg: msg})
	}
	return errs.errOrNil()
}
