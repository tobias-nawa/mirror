// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"strings"
	"testing"
)

// The rules of TOML 1.0.0 for keys and tables that are defined twice. Each case has exactly one finding.
var treeCases = []parseCase{
	{"key twice", "a = 1\na = 2", "2:1: the key is defined twice; the first is on line 1. Remove one of them."},
	{"key twice, once in quotes", "a = 1\n\"a\" = \"x\"", "2:1: the key is defined twice"},
	{"key twice, once as an escape", "ab = 1\n\"a\\u0062\" = 1", "2:1: the key is defined twice"},
	{"key twice in a list entry", "[[p]]\nm = 1\nm = 2", "3:1: the key is defined twice; the first is on line 2."},
	{"table twice", "[a]\n[a]", "2:1: the table is defined twice; the first header is on line 1."},
	{"table twice with quotes", "[a.b]\n[a.\"b\"]", "2:1: the table is defined twice"},
	{"table twice after its sub-table", "[a.b]\n[a]\n[a]", "3:1: the table is defined twice; the first header is on line 2."},
	{"sub-table twice in one list entry", "[[a]]\n[a.b]\n[a.b]", "3:1: the table is defined twice"},
	{"key redefined as a table", "a = 1\n[a]", "2:1: the header names an integer from line 1, not a table."},
	{"key redefined as a deeper table", "[a]\nb = \"x\"\n[a.b.c]", "3:1: a name in the header is a string from line 2, not a table."},
	{"key below a table of the same name", "[a.b]\n[a]\nb = 1", "3:1: the key is defined twice; the first is on line 1."},
	{"list of strings redefined as a table", "a = []\n[a]", "2:1: the header names a list of strings from line 1, not a table."},
	{"table redefined as a list of tables", "[a]\n[[a]]", "2:1: the [[list]] header names a table from line 1."},
	{"list of strings extended as a list of tables", "a = []\n[[a]]", "2:1: the [[list]] header names a list of strings from line 1."},
	{"implicit table redefined as a list of tables", "[[a.b]]\n[[a]]", "2:1: the [[list]] header names a table from line 1."},
	{"list of tables redefined as a table", "[[a]]\n[a]", "2:1: the header names a list of tables from line 1. Write [[ ]] for a new entry."},
	{"key redefined as a list of tables", "a = true\n[[a]]", "2:1: the [[list]] header names a boolean from line 1."},
	{"key in a list entry redefined as a table", "[[a]]\nb = 1\n[a.b]", "3:1: the header names an integer from line 2, not a table."},
}

func TestParseTreeRules(t *testing.T) {
	for _, c := range treeCases {
		t.Run(c.name, func(t *testing.T) {
			d, err := Parse("f.toml", []byte(c.in))
			if err == nil {
				t.Fatalf("accepted, printed as %q", format(d))
			}
			list := errorList(t, err)
			if len(list) != 1 || !strings.HasPrefix(list[0].Error(), "f.toml:"+c.want) {
				t.Errorf("got\n%v\nwant one finding that starts with\nf.toml:%s", err, c.want)
			}
		})
	}
}

// findings returns "line:column" of each finding of a refused file.
func findings(t *testing.T, in string) []string {
	t.Helper()
	_, err := Parse("f.toml", []byte(in))
	if err == nil {
		t.Fatalf("Parse(%q) accepted the file", in)
	}
	var out []string
	for _, e := range errorList(t, err) {
		out = append(out, fmt.Sprintf("%d:%d", e.Line, e.Column))
	}
	return out
}

func TestParseCollectsFindings(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"one per broken line", "a = 1.5\nb = 2\nc = -1\nd = {}\n", "1:5 3:5 4:5"},
		{"a broken list gives one finding", "a = [\n  \"x\",\n  1,\n  \"y\",\n]\nb = 1\nb = 2", "3:3 7:1"},
		{"a broken list skips comments and strings", "a = [\n 1, # ]\n \"a\\\"]\", 'b]',\n]\nb = 1\nb = 2", "2:2 6:1"},
		{"a broken list at the end of the file", "a = [1\n\"x\"", "1:6"},
		{"a broken string in a list", "a = [\n  \"x\n  \"y\",\n]\nb = 1\nb = 2", "2:3 6:1"},
		{"a list without ] ends at the next header", "a = [\"x\"\n[t]\nk = 1\nk = 2", "2:1 4:1"},
		{"keys after a broken header are not stored", "[a\nb = 1\nb = 2\n[c]\nd = 1\nd = 2", "1:3 6:1"},
		{"keys after a table defined twice are not stored", "[a]\nb = 1\n[a]\nb = 1\n[c]\nb = 1\nb = 2", "3:1 7:1"},
		{"invalid UTF-8 on two lines", "a = \"\xff\"\nb = 1\nc = \"x\xfe\"", "1:6 3:7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := strings.Join(findings(t, c.in), " "); got != c.want {
				t.Errorf("findings at %s, want %s", got, c.want)
			}
		})
	}
}

func TestParseStopsAfterMaxErrors(t *testing.T) {
	got := findings(t, strings.Repeat("a = 1.5\n", maxErrors+5))
	if len(got) != maxErrors+1 {
		t.Fatalf("got %d findings, want %d", len(got), maxErrors+1)
	}
	_, err := Parse("f.toml", []byte(strings.Repeat("a = 1.5\n", maxErrors+5)))
	list := errorList(t, err)
	if last := list[maxErrors].Error(); last != "f.toml:21:5: stopped after 20 errors. Fix these and check the file again." {
		t.Errorf("last finding %q", last)
	}
	if got := findings(t, strings.Repeat("a = 1.5\n", maxErrors)); len(got) != maxErrors {
		t.Errorf("got %d findings for %d broken lines", len(got), maxErrors)
	}
}

func TestErrorFormat(t *testing.T) {
	// A dotted key on line 18, the line of the example in docs/concepts/07-configuration.md.
	in := strings.Repeat("\n", 17) + "policy.cooldown = \"7d\"\n"
	_, err := Parse("mirror.toml", []byte(in))
	want := "mirror.toml:18:1: dotted key left of =. Write the last name of the key under a [table] header with " +
		"the names before it."
	if err == nil || err.Error() != want {
		t.Errorf("got %v, want %s", err, want)
	}
	list := ErrorList{{File: "a", Pos: Pos{1, 2}, Msg: "x."}, {File: "a", Msg: "y."}}
	if got := list.Error(); got != "a:1:2: x.\na: y." {
		t.Errorf("ErrorList.Error() = %q", got)
	}
	if ErrorList(nil).errOrNil() != nil {
		t.Error("an empty list is not a nil error")
	}
}
