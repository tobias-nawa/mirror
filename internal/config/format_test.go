// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// format prints a document as TOML in one canonical form: keys sorted, values before tables, a header for every
// table. Parsing the output gives the same tree, which the fuzz target checks.
func format(d *Document) string {
	var b strings.Builder
	formatTable(&b, d.root)
	return b.String()
}

func formatTable(b *strings.Builder, t *Table) {
	keys := slices.Sorted(slices.Values(t.order))
	for _, k := range keys {
		v := t.entries[k].val
		if v.kind != kindTable && v.kind != kindTables {
			b.WriteString(quoteKey(k) + " = " + formatValue(v) + "\n")
		}
	}
	for _, k := range keys {
		v := t.entries[k].val
		switch v.kind {
		case kindTable:
			b.WriteString("[" + v.table.Name() + "]\n")
			formatTable(b, v.table)
		case kindTables:
			for _, elem := range v.tables {
				b.WriteString("[[" + elem.Name() + "]]\n")
				formatTable(b, elem)
			}
		}
	}
}

func formatValue(v value) string {
	switch v.kind {
	case kindString:
		return quoteString(v.str)
	case kindInt:
		return strconv.FormatInt(v.num, 10)
	case kindBool:
		return strconv.FormatBool(v.flag)
	}
	items := make([]string, len(v.list))
	for i, s := range v.list {
		items[i] = quoteString(s)
	}
	return "[" + strings.Join(items, ", ") + "]"
}

// mustParse parses a document that a test expects to be valid.
func mustParse(t *testing.T, in string) *Document {
	t.Helper()
	d, err := Parse("f.toml", []byte(in))
	if err != nil {
		t.Fatalf("Parse(%q): %v", in, err)
	}
	return d
}

// errorList returns the findings of a failed parse.
func errorList(t *testing.T, err error) ErrorList {
	t.Helper()
	var list ErrorList
	if !errors.As(err, &list) {
		t.Fatalf("error %v (%T) is not an ErrorList", err, err)
	}
	return list
}

func TestFormatRoundTrip(t *testing.T) {
	for _, c := range validCases {
		t.Run(c.name, func(t *testing.T) {
			out := format(mustParse(t, c.in))
			if again := format(mustParse(t, out)); again != out {
				t.Errorf("printed again:\n%s\nfirst print:\n%s", again, out)
			}
		})
	}
}

// relaxed raises the limits for a printed document: quoting and full header paths can make it longer than its
// source.
var relaxed = limits{fileSize: 1 << 30, lineLength: 1 << 30, depth: maxDepth, entries: 1 << 30}

func FuzzParse(f *testing.F) {
	for _, c := range validCases {
		f.Add([]byte(c.in))
	}
	for _, c := range invalidCases {
		f.Add([]byte(c.in))
	}
	for _, c := range treeCases {
		f.Add([]byte(c.in))
	}
	for _, b := range docBlocks(f) {
		f.Add([]byte(b))
	}
	valid, invalid := tomlTestCases(f)
	for _, name := range append(valid, invalid...) {
		f.Add(readCase(f, name))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Parse("f.toml", data)
		if err != nil {
			checkFindings(t, data, err)
			return
		}
		out := format(d)
		d2, err := parse("f.toml", []byte(out), relaxed)
		if err != nil {
			t.Fatalf("printed document does not parse: %v\ninput: %q\nprinted: %q", err, data, out)
		}
		if again := format(d2); again != out {
			t.Fatalf("printed document parses to another tree\ninput: %q\nfirst: %q\nsecond: %q", data, out, again)
		}
	})
}

// checkFindings checks the shape of the findings of a refused file: 1 to maxErrors+1 of them, each in the file.
func checkFindings(t *testing.T, data []byte, err error) {
	var list ErrorList
	if !errors.As(err, &list) || len(list) == 0 || len(list) > maxErrors+1 {
		t.Fatalf("findings: %v (%T)", err, err)
	}
	lines := strings.Count(string(data), "\n") + 1
	for _, e := range list {
		if e.File != "f.toml" || e.Line < 0 || e.Line > lines || e.Line > 0 && e.Column < 1 || e.Msg == "" {
			t.Fatalf("finding out of range: %q (file has %d lines)", e.Error(), lines)
		}
	}
}
