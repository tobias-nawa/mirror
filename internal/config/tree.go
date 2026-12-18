// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"slices"
	"strings"
	"unicode"
)

// kind is the type of a value. The subset of decision 0020 has no other types.
type kind int

const (
	kindString kind = iota + 1
	kindInt
	kindBool
	kindList
	kindTable
	kindTables
)

// String names the kind for a message: "policy.cooldown is an integer".
func (k kind) String() string {
	switch k {
	case kindString:
		return "a string"
	case kindInt:
		return "an integer"
	case kindBool:
		return "a boolean"
	case kindList:
		return "a list of strings"
	case kindTable:
		return "a table"
	}
	return "a list of tables"
}

// hint says how to write a value of the kind.
func (k kind) hint() string {
	switch k {
	case kindString:
		return "Write it in quotes."
	case kindInt:
		return "Write a whole number without quotes."
	case kindBool:
		return "Write true or false without quotes."
	case kindList:
		return "Write strings in square brackets."
	case kindTable:
		return "Write it as a [table] header."
	}
	return "Write each entry under a [[list]] header."
}

// value is one value of the tree. Only the field of its kind is set.
type value struct {
	kind   kind
	pos    Pos
	str    string
	num    int64
	flag   bool
	list   []string
	table  *Table
	tables []*Table
}

// entry is one key of a table with its value.
type entry struct {
	key    string
	keyPos Pos
	val    value
}

// Document is a parsed config file.
type Document struct {
	name string
	root *Table
}

// Name returns the file name that Parse got. Every finding names it.
func (d *Document) Name() string { return d.name }

// Root returns the top level of the file: the keys before the first header, and the tables.
func (d *Document) Root() *Table { return d.root }

// Table is the top level, one [table], or one entry of a [[list]].
type Table struct {
	file    string
	path    []string
	pos     Pos
	defined bool // by its own header; a table that only a deeper header names can still get one
	element bool // one entry of a [[list]]
	order   []string
	entries map[string]*entry
}

func newTable(file string, path []string, pos Pos) *Table {
	return &Table{file: file, path: slices.Clone(path), pos: pos, entries: map[string]*entry{}}
}

func (t *Table) add(e *entry) {
	t.order = append(t.order, e.key)
	t.entries[e.key] = e
}

// Name returns the path of the table as a header writes it, such as mirrors.npmjs.packages."left-pad".policy. The
// top level has the empty name.
func (t *Table) Name() string { return joinPath(t.path) }

// Pos returns the position of the header of the table, or 1:1 for the top level.
func (t *Table) Pos() Pos { return t.pos }

// where names the table in a message: "in [policy]", "in [[exemptions]]", or "at the top level".
func (t *Table) where() string {
	switch {
	case len(t.path) == 0:
		return "at the top level"
	case t.element:
		return "in [[" + t.Name() + "]]"
	}
	return "in [" + t.Name() + "]"
}

// keyPath names a key of the table by its path, such as policy.cooldown.
func (t *Table) keyPath(key string) string {
	return joinPath(append(slices.Clone(t.path), key))
}

func joinPath(path []string) string {
	parts := make([]string, len(path))
	for i, k := range path {
		parts[i] = quoteKey(k)
	}
	return strings.Join(parts, ".")
}

// quoteKey writes a key as TOML: bare when it can be, else in double quotes.
func quoteKey(k string) string {
	if k != "" && strings.IndexFunc(k, func(r rune) bool { return !isBareChar(r) }) < 0 {
		return k
	}
	return quoteString(k)
}

// quoteString writes s as a TOML basic string. A character that a terminal does not print, such as a bidirectional
// control, is written as an escape, so a message cannot hide or reorder text.
func quoteString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\t':
			b.WriteString(`\t`)
		case !unicode.IsPrint(r) && r != ' ':
			writeEscape(&b, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func writeEscape(b *strings.Builder, r rune) {
	const hex = "0123456789ABCDEF"
	digits, prefix := 4, `\u`
	if r > 0xFFFF {
		digits, prefix = 8, `\U`
	}
	b.WriteString(prefix)
	for i := digits - 1; i >= 0; i-- {
		b.WriteByte(hex[(r>>(4*i))&0xF])
	}
}

// isBareChar reports whether r may appear in a bare key: ASCII letters, digits, "_", and "-" (TOML 1.0.0, Keys).
func isBareChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-'
}

// openTable follows a header path from the top level and returns the table the header opens. A name on the way that
// does not exist becomes a table without a header. A name on the way that holds a [[list]] leads to its last entry,
// as TOML 1.0.0 defines for arrays of tables.
func (p *parser) openTable(path []string, list bool, pos Pos) (*Table, *Error) {
	t := p.root
	for i := range len(path) - 1 {
		next, err := p.descend(t, path[:i+1], pos)
		if err != nil {
			return nil, err
		}
		t = next
	}
	e := t.entries[path[len(path)-1]]
	if list {
		return p.openListEntry(t, e, path, pos)
	}
	return p.defineTable(t, e, path, pos)
}

func (p *parser) descend(t *Table, path []string, pos Pos) (*Table, *Error) {
	name := path[len(path)-1]
	e := t.entries[name]
	if e == nil {
		p.count()
		sub := newTable(p.name, path, pos)
		t.add(&entry{key: name, keyPos: pos, val: value{kind: kindTable, pos: pos, table: sub}})
		return sub, nil
	}
	switch e.val.kind {
	case kindTable:
		return e.val.table, nil
	case kindTables:
		return e.val.tables[len(e.val.tables)-1], nil
	}
	return nil, p.errAt(pos, "%s is %s from line %d, not a table. Rename the table or the key.",
		joinPath(path), e.val.kind, e.keyPos.Line)
}

func (p *parser) defineTable(t *Table, e *entry, path []string, pos Pos) (*Table, *Error) {
	if e == nil {
		sub := newTable(p.name, path, pos)
		sub.defined = true
		t.add(&entry{key: path[len(path)-1], keyPos: pos, val: value{kind: kindTable, pos: pos, table: sub}})
		return sub, nil
	}
	switch {
	case e.val.kind == kindTable && !e.val.table.defined:
		e.val.table.defined = true
		e.val.table.pos = pos
		return e.val.table, nil
	case e.val.kind == kindTable:
		return nil, p.errAt(pos, "table [%s] is defined twice; the first header is on line %d. Merge the two tables.",
			joinPath(path), e.val.table.pos.Line)
	case e.val.kind == kindTables:
		return nil, p.errAt(pos, "[%s] is a list of tables from line %d. Write [[%s]] for a new entry.",
			joinPath(path), e.keyPos.Line, joinPath(path))
	}
	return nil, p.errAt(pos, "%s is %s from line %d, not a table. Rename the table or the key.",
		joinPath(path), e.val.kind, e.keyPos.Line)
}

func (p *parser) openListEntry(t *Table, e *entry, path []string, pos Pos) (*Table, *Error) {
	elem := newTable(p.name, path, pos)
	elem.defined = true
	elem.element = true
	switch {
	case e == nil:
		t.add(&entry{key: path[len(path)-1], keyPos: pos, val: value{kind: kindTables, pos: pos, tables: []*Table{elem}}})
	case e.val.kind == kindTables:
		e.val.tables = append(e.val.tables, elem)
	default:
		return nil, p.errAt(pos, "[[%s]] names %s from line %d. A [[list]] needs a name of its own.",
			joinPath(path), e.val.kind, e.keyPos.Line)
	}
	return elem, nil
}

// setKey stores a key of the current table. After a broken header there is no current table: the line is still
// checked, and nothing is stored.
func (p *parser) setKey(key string, keyPos Pos, v value) *Error {
	if p.cur == nil {
		return nil
	}
	if old := p.cur.entries[key]; old != nil {
		return p.errAt(keyPos, "key `%s` is defined twice; the first is on line %d. Remove one of them.",
			quoteKey(key), old.keyPos.Line)
	}
	p.cur.add(&entry{key: key, keyPos: keyPos, val: v})
	return nil
}
