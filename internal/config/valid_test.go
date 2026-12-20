// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"strings"
	"testing"
)

type parseCase struct {
	name string
	in   string
	want string // valid cases: the document printed by format; invalid cases: "line:column: message" of a finding
}

// Non-ASCII input is built from escapes, so this file passes the ascii gate.
var validCases = []parseCase{
	{"empty file", "", ""},
	{"only comments and blank lines", "# a comment\n\n   # indented\n\t\n", ""},
	{"version", "version = 1\n", "version = 1\n"},
	{"no line break at the end", "version = 1", "version = 1\n"},
	{"CRLF line breaks", "a = 1\r\n[t]\r\nb = \"x\"\r\n", "a = 1\n[t]\nb = \"x\"\n"},
	{"every value type", "s = \"a\"\nl = 'b'\ni = 0\nt = true\nf = false\nlist = [\"a\", 'b']\nempty = []\n",
		"empty = []\nf = false\ni = 0\nl = \"b\"\nlist = [\"a\", \"b\"]\ns = \"a\"\nt = true\n"},
	{"largest integer", "n = 9223372036854775807", "n = 9223372036854775807\n"},
	{"zero", "n = 0", "n = 0\n"},
	{"no whitespace around =", "a=\"b\"", "a = \"b\"\n"},
	{"tabs and indentation", "\t a \t=\t1\t# c\n", "a = 1\n"},
	{"comment after values and headers", "[t] # c\na = \"#\" # c\nb = [\"x\"] # c\n", "[t]\na = \"#\"\nb = [\"x\"]\n"},
	{"comment with non-ASCII and tab", "# caf\u00e9\tand \U0001F600\n", ""},
	{"escapes", `s = "q\"b\\t\tu\u00e9U\U0001F600"`, "s = \"q\\\"b\\\\t\\tu\u00e9U\U0001F600\"\n"},
	{"raw tab and non-ASCII in a string", "s = \"a\tb \u00e9\"", "s = \"a\\tb \u00e9\"\n"},
	{"literal string keeps backslashes", `p = 'C:\dir\n'`, "p = \"C:\\\\dir\\\\n\"\n"},
	{"empty strings", "a = \"\"\nb = ''", "a = \"\"\nb = \"\"\n"},
	{"hash inside strings", "a = \"x # y\"\nb = 'x # y'", "a = \"x # y\"\nb = \"x # y\"\n"},
	{"invisible character is escaped on print", "s = \"a\u202eb\"", "s = \"a\\u202Eb\"\n"},
	{"quoted keys", "\"a b\" = 1\n\"mirror-admins\" = \"admin\"\n", "\"a b\" = 1\nmirror-admins = \"admin\"\n"},
	{"quoted key with an escape is the bare key", `"cool\u0064own" = "3d"`, "cooldown = \"3d\"\n"},
	{"bare keys of digits, dashes, and underscores", "1 = 1\na-b_C = 2", "1 = 1\na-b_C = 2\n"},
	{"keys differ in case", "a = 1\nA = 2", "A = 2\na = 1\n"},
	{"dotted header", "[a.b.c]\nk = 1", "[a]\n[a.b]\n[a.b.c]\nk = 1\n"},
	{"whitespace in a header", "[ a . \"b c\" ]\n[[ l ]]", "[a]\n[a.\"b c\"]\n[[l]]\n"},
	{"quoted header names", "[mirrors.npmjs.packages.\"left-pad\".policy]\ncooldown = \"14d\"",
		"[mirrors]\n[mirrors.npmjs]\n[mirrors.npmjs.packages]\n[mirrors.npmjs.packages.left-pad]\n" +
			"[mirrors.npmjs.packages.left-pad.policy]\ncooldown = \"14d\"\n"},
	{"header with the most names", "[a.b.c.d.e.f.g.h]",
		"[a]\n[a.b]\n[a.b.c]\n[a.b.c.d]\n[a.b.c.d.e]\n[a.b.c.d.e.f]\n[a.b.c.d.e.f.g]\n[a.b.c.d.e.f.g.h]\n"},
	{"list of tables", "[[p]]\nm = \"a\"\n[[p]]\nm = \"b\"", "[[p]]\nm = \"a\"\n[[p]]\nm = \"b\"\n"},
	{"list of tables under a table", "[[m.n.policy.deny]]\npackage = \"x\"",
		"[m]\n[m.n]\n[m.n.policy]\n[[m.n.policy.deny]]\npackage = \"x\"\n"},
	{"table under the last entry of a list", "[[a]]\nx = 1\n[a.b]\ny = 1\n[[a]]\nx = 2\n[a.b]\ny = 2",
		"[[a]]\nx = 1\n[a.b]\ny = 1\n[[a]]\nx = 2\n[a.b]\ny = 2\n"},
	{"list under the last entry of a list", "[[a]]\n[[a.b]]\nx = 1\n[[a.b]]\nx = 2\n[[a]]\n[[a.b]]\nx = 3",
		"[[a]]\n[[a.b]]\nx = 1\n[[a.b]]\nx = 2\n[[a]]\n[[a.b]]\nx = 3\n"},
	{"table defined after its sub-table", "[a.b]\nx = 1\n[a]\ny = 2", "[a]\ny = 2\n[a.b]\nx = 1\n"},
	{"table defined after a list under it", "[[a.b]]\nx = 1\n[a]\ny = 2", "[a]\ny = 2\n[[a.b]]\nx = 1\n"},
	{"list over several lines", "l = [\n  \"a\", # first\n\n  # a comment\n  'b',\n]\nn = 1",
		"l = [\"a\", \"b\"]\nn = 1\n"},
	{"list with CRLF and a trailing comma", "l = [\r\n\"a\",\r\n]\r\n", "l = [\"a\"]\n"},
	{"empty list over lines", "l = [\n]", "l = []\n"},
	{"spaces at the end of the file", "a = 1\n   ", "a = 1\n"},
	{"comment before CRLF", "# c\r\na = 1 # d\r\n", "a = 1\n"},
	{"invisible character above U+FFFF", "s = \"\U000E0001\"", "s = \"\\U000E0001\"\n"},
}

func TestParseValid(t *testing.T) {
	for _, c := range validCases {
		t.Run(c.name, func(t *testing.T) {
			if got := format(mustParse(t, c.in)); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

func TestParseLimits(t *testing.T) {
	long := "a = \"" + strings.Repeat("x", maxLineLength-6) + "\"\n"
	mustParse(t, long)
	mustParse(t, strings.Repeat("\n", MaxFileSize))
	if _, err := parse("f.toml", []byte("a = [\"x\", \"y\"]\nb = 1"), limits{100, 100, 2, 4}); err != nil {
		t.Errorf("4 entries with a limit of 4: %v", err)
	}
}
