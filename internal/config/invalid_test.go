// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"strconv"
	"strings"
	"testing"
)

// Each case has exactly one finding. Non-ASCII and control characters are built from escapes.
var invalidCases = []parseCase{
	// Keys.
	{"dotted key", "a.b = 1", "1:1: dotted key left of =. Write the last name of the key under a [table] header"},
	{"dotted key in a table", "[x]\npolicy . \"cool down\" = 1",
		"2:1: dotted key left of =."},
	{"dotted key without =", "a.b", "1:4: expected = after the key."},
	{"broken dotted key", "a. = 1", "1:4: expected a key after the dot."},
	{"missing =", "a 1", "1:3: expected = after the key."},
	{"no key", "= 1", "1:1: expected a key, a [table] header, or a comment."},
	{"empty quoted key", `"" = 1`, "1:1: empty key."},
	{"key in single quotes", "'a' = 1", "1:1: keys in single quotes are not supported."},
	{"key over several lines", `"""a""" = 1`, "1:1: a key cannot be a string over several lines."},
	{"non-ASCII bare key", "caf\u00e9 = 1", "1:4: expected = after the key."},
	{"two keys on a line", "a = 1 b = 2", "1:7: unexpected text at the end of the line."},
	{"text after a string", `a = "x"y`, "1:8: unexpected text at the end of the line."},

	// Values outside the subset.
	{"missing value", "a =", "1:4: missing value after =."},
	{"missing value before a comment", "a = # c", "1:5: missing value after =."},
	{"inline table", "a = {b = 1}", "1:5: inline tables are not supported."},
	{"string over lines", `a = """x"""`, "1:5: strings over several lines are not supported."},
	{"literal string over lines", "a = '''x'''", "1:5: strings over several lines are not supported."},
	{"float", "a = 1.5", "1:5: floats are not supported."},
	{"float with exponent", "a = 1e3", "1:5: floats are not supported."},
	{"inf", "a = inf", "1:5: floats are not supported."},
	{"negative nan", "a = -nan", "1:5: floats are not supported."},
	{"date", "a = 1979-05-27", "1:5: dates and times are not supported."},
	{"date and time", "a = 1979-05-27T07:32:00Z", "1:5: dates and times are not supported."},
	{"time", "a = 07:32:00", "1:5: dates and times are not supported."},
	{"plus sign", "a = +1", "1:5: integers with a sign are not supported."},
	{"minus sign", "a = -1", "1:5: integers with a sign are not supported."},
	{"minus zero", "a = -0", "1:5: integers with a sign are not supported."},
	{"underscore", "a = 1_000", "1:5: integers with an underscore are not supported."},
	{"hex", "a = 0xDEADBEEF", "1:5: integers with a base prefix (0x, 0o, 0b) are not supported."},
	{"octal", "a = 0o7", "1:5: integers with a base prefix"},
	{"binary", "a = 0b1", "1:5: integers with a base prefix"},
	{"leading zero", "a = 01", "1:5: integers with a leading zero are not valid TOML."},
	{"integer too large", "a = 9223372036854775808", "1:5: the integer is larger than 9223372036854775807"},
	{"word", "a = yes", "1:5: the value is not a string, an integer, true, or false."},
	{"capital True", "a = True", "1:5: the value is not a string"},
	{"digits and letters", "a = 12ab", "1:5: the value is not a string"},
	{"lone sign", "a = -", "1:5: the value is not a string"},

	// Lists.
	{"list of integers", "a = [1, 2]", "1:6: a list holds only strings."},
	{"list in a list", `a = [["x"]]`, "1:6: lists inside a list are not supported."},
	{"table in a list", "a = [{}]", "1:6: inline tables are not supported."},
	{"mixed list", `a = ["x", 1]`, "1:11: a list holds only strings."},
	{"list not closed", `a = ["x"`, "1:5: the list is not closed."},
	{"list not closed at a comment", "a = [\"x\", # c", "1:5: the list is not closed."},
	{"missing comma", `a = ["x" "y"]`, "1:10: expected , or ] in the list."},
	{"only a comma", "a = [,]", "1:6: a list holds only strings."},
	{"two commas", `a = ["x",,]`, "1:10: a list holds only strings."},
	{"string over lines in a list", "a = [\"\"\"x\"\"\"]", "1:6: strings over several lines are not supported."},
	{"carriage return in a list", "a = [\r\"x\"]", "1:6: carriage return without a line feed."},
	{"control character in a list comment", "a = [ # \x01\n]", "1:9: control character U+0001 in a comment."},

	// Strings.
	{"string not closed", `a = "x`, "1:5: the string is not closed on this line. Add the closing \"."},
	{"literal string not closed", "a = 'x", "1:5: the string is not closed on this line. Add the closing '."},
	{"line break in a string", "a = \"x\nb = 1", "1:5: the string is not closed on this line."},
	{"line break in a literal string", "a = 'x\nb = 1", "1:5: the string is not closed on this line."},
	{"control character in a string", "a = \"x\x01\"", "1:7: control character U+0001 in a string."},
	{"control character in a literal string", "a = 'x\x1b'", "1:7: control character U+001B in a string."},
	{"DEL in a string", "a = \"\x7f\"", "1:6: control character U+007F in a string."},
	{"C1 control in a string", "a = \"\u0085\"", "1:6: control character U+0085 in a string."},
	{"carriage return in a string", "a = \"x\r\"", "1:7: control character U+000D in a string."},
	{"escaped line break", `a = "x\n"`, "1:7: the escape \\n is a control character."},
	{"escaped backspace", `a = "\b"`, "1:6: the escape \\b is a control character."},
	{"escaped NUL", `a = "\u0000"`, "1:6: the escape is the control character U+0000."},
	{"escaped ESC", `a = "\U0000001b"`, "1:6: the escape is the control character U+001B."},
	{"unknown escape", `a = "\x41"`, "1:6: unknown escape."},
	{"escape \\e of TOML 1.1", `a = "\e"`, "1:6: unknown escape."},
	{"backslash at the end of the line", "a = \"x\\\nb = 1", "1:7: unknown escape."},
	{"backslash at the end of the file", "a = \"x\\", "1:7: the string is not closed on this line."},
	{"short unicode escape", `a = "\u12"`, "1:6: the escape \\u needs 4 hex digits."},
	{"unicode escape with a sign", `a = "\u+123"`, "1:6: the escape \\u needs 4 hex digits."},
	{"unicode escape at the end of the file", `a = "\U0001`, "1:6: the escape \\U needs 8 hex digits."},
	{"surrogate escape", `a = "\uD800"`, "1:6: the escape does not name a Unicode character."},
	{"escape above U+10FFFF", `a = "\U00110000"`, "1:6: the escape does not name a Unicode character."},
	{"control character in a key", "\"a\x01\" = 1", "1:3: control character U+0001 in a string."},

	// Comments and line breaks.
	{"control character in a comment", "# a\x01", "1:4: control character U+0001 in a comment."},
	{"DEL in a comment", "a = 1 # \x7f", "1:9: control character U+007F in a comment."},
	{"carriage return alone in a comment", "# a\rb", "1:4: control character U+000D in a comment."},
	{"carriage return as line break", "a = 1\rb = 2", "1:6: carriage return without a line feed."},
	{"carriage return on an empty line", "\r", "1:1: carriage return without a line feed."},

	// Headers.
	{"empty header", "[]", "1:2: expected a table name."},
	{"header ends with a dot", "[a.]", "1:4: expected a table name."},
	{"header starts with a dot", "[.a]", "1:2: expected a table name."},
	{"header not closed", "[a", "1:3: expected ] at the end of the header."},
	{"list header not closed", "[[a]", "1:4: expected ]] at the end of the header."},
	{"list header with a space in ]]", "[[a] ]", "1:4: expected ]] at the end of the header."},
	{"text after a header", "[a]x", "1:4: unexpected text at the end of the line."},
	{"key after a header", "[a] b = 1", "1:5: unexpected text at the end of the line."},
	{"header name in single quotes", "['a']", "1:2: keys in single quotes are not supported."},
	{"empty header name", "[\"\"]", "1:2: empty key."},
	{"header with too many names", "[a.b.c.d.e.f.g.h.i]", "1:18: the header has more than 8 names."},

	// File.
	{"byte order mark", "\xEF\xBB\xBFa = 1", "1:1: the file starts with a byte order mark."},
	{"invalid UTF-8", "a = 1\nb = \"x\xff\"", "2:7: the text is not valid UTF-8."},
	{"value is not repeated", "secret = hunter2-pass", "1:10: the value is not a string, an integer, true, or false."},
	{"lone token is not repeated", "ghp_abcdef", "1:11: expected = after the key."},
}

func TestParseInvalid(t *testing.T) {
	for _, c := range invalidCases {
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

// secretKeyDocs put a pasted token where a key or a table name goes, in every form that gives a finding.
var secretKeyDocs = []string{
	"ghp_abc123", "ghp_abc123 x", "ghp_abc123.x = 1", "x.ghp_abc123 = 1", "\"ghp_abc123\".\"x\" = 1",
	"ghp_abc123 = 1\nghp_abc123 = 2", "[ghp_abc123]\n[ghp_abc123]", "ghp_abc123 = 1\n[ghp_abc123]",
	"ghp_abc123 = 1\n[ghp_abc123.x]", "[[ghp_abc123]]\n[ghp_abc123]", "[ghp_abc123]\n[[ghp_abc123]]",
	"[ghp_abc123.x]\nx = 1\n[ghp_abc123.x]", "[ghp_abc123 x]", "[[ghp_abc123]",
}

func TestFindingsDoNotRepeatKeys(t *testing.T) {
	for _, in := range secretKeyDocs {
		_, err := Parse("f.toml", []byte(in))
		if err == nil || strings.Contains(err.Error(), "ghp_abc123") {
			t.Errorf("Parse(%q) = %v, want a finding without the key", in, err)
		}
	}
	d := mustParse(t, "ghp_abc123 = 1\nGHP_ABC123 = 2\n[ghp_abc123x]\nk = \"v\"")
	root := d.Root()
	sub, _, _ := root.Table("ghp_abc123x")
	errs := []error{root.CheckKeys(), root.CheckKeys("other"), sub.CheckKeys(), errOnly(sub.Int("k"))}
	for _, err := range errs {
		if err == nil || strings.Contains(err.Error(), "ghp_abc123") || strings.Contains(err.Error(), "GHP_ABC123") {
			t.Errorf("finding %v names a key that the caller did not pass", err)
		}
	}
	if err := root.CheckKeys("GHP_abc123"); err == nil || !strings.Contains(err.Error(), "Write GHP_abc123.") {
		t.Errorf("CheckKeys does not name the allowed spelling: %v", err)
	}
}

func errOnly[T any](_ T, _ bool, err error) error { return err }

func TestFindingsDoNotRepeatValues(t *testing.T) {
	for _, in := range []string{"s = hunter2", "s = hunter2.x", "hunter2", "hunter2 x", "s = [hunter2]", "s = 1hunter2"} {
		_, err := Parse("f.toml", []byte(in))
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("Parse(%q) = %v, want a finding without the value", in, err)
		}
	}
}

func TestParseFileLimits(t *testing.T) {
	cases := []struct {
		name string
		in   string
		lim  limits
		want string
	}{
		{"file too large", strings.Repeat("\n", MaxFileSize+1), defaultLimits,
			"f.toml: the file has 1048577 bytes; the limit is 1048576."},
		{"line too long", "a = 1\n" + strings.Repeat(" ", maxLineLength+1) + "\r\n", defaultLimits,
			"f.toml:2:1: the line has 8193 bytes; the limit is 8192."},
		{"too many keys", "a = 1\nb = 2\nc = 3", limits{100, 100, 2, 2},
			"f.toml:3:5: the file has more than 2 keys, tables, and list entries."},
		{"too many list entries", "a = [\"x\", \"y\"]\nb = 1", limits{100, 100, 2, 2},
			"f.toml:1:14: the file has more than 2 keys, tables, and list entries."},
		{"no finding after the limit", "a = [\"x\", 1]", limits{100, 100, 2, 1},
			"f.toml:1:9: the file has more than 1 keys, tables, and list entries."},
		{"too many tables", "[a.b.c]", limits{100, 100, 4, 2},
			"f.toml:1:8: the file has more than 2 keys, tables, and list entries."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := parse("f.toml", []byte(c.in), c.lim)
			if list := errorList(t, err); len(list) != 1 || !strings.HasPrefix(list[0].Error(), c.want) {
				t.Errorf("got\n%v\nwant one finding that starts with\n%s", err, c.want)
			}
		})
	}
}

// TestParseReportsEveryFinding: after a finding inside a value the parser skips the whole value, also over lines,
// and reads on, so the file gives one finding per mistake and none for the content of a refused value.
func TestParseReportsEveryFinding(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string // line:column of each finding
	}{
		{"string over lines", "a = \"\"\"x\nb = 1\n\"\"\"\nc d\n", []string{"1:5", "4:3"}},
		{"literal string over lines with quotes", "a = '''x\n''''\nb c", []string{"1:5", "3:3"}},
		{"escaped quote in a string over lines", "a = \"\"\"x\\\"\"\"\n\"\"\"\nb c", []string{"1:5", "3:3"}},
		{"inline table with a list over lines", "a = {b = [\n1]}\nc d", []string{"1:5", "3:3"}},
		{"dotted key with a value over lines", "a.b = [\n\"x\",\n]\nc d", []string{"1:1", "4:3"}},
		{"list of lists", "a = [\n[\"x\"],\n[\"y\"],\n]\nb c", []string{"2:1", "5:3"}},
		{"list not closed before a header", "a = [\"x\"\n[t]\nb = c\n", []string{"2:1", "3:5"}},
		{"indented header ends a broken list", "a = [\n \"x\",\n 1,\n  [t] # c\nk = 1 1", []string{"3:2", "5:7"}},
		{"list that looks like a header", "a = [\n1,\n[\"x\"]\n]\nb = 1", []string{"2:1", "4:1"}},
		{"string over lines that is not closed", "a = \"\"\"x\nb c\n", []string{"1:5"}},
		{"two broken lists", "a = [1,\n2]\nb = [\n'x', 3]", []string{"1:6", "4:6"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse("f.toml", []byte(c.in))
			list := errorList(t, err)
			var got []string
			for _, e := range list {
				got = append(got, strconv.Itoa(e.Line)+":"+strconv.Itoa(e.Column))
			}
			if strings.Join(got, " ") != strings.Join(c.want, " ") {
				t.Errorf("findings at %v, want %v\n%v", got, c.want, err)
			}
		})
	}
}

func TestIsHeaderLine(t *testing.T) {
	for in, want := range map[string]bool{
		"[a]": true, "  [[a . \"b c\".'d']] # c\nx": true, "[a]\r\n": true, "[a]\t": true,
		"a = [": false, "[\"x\"], 1": false, "[1, 2]": false, "[\"x]": false, "[a] b": false, "[[a]": false, "": false,
	} {
		if got := isHeaderLine([]byte(in)); got != want {
			t.Errorf("isHeaderLine(%q) = %v, want %v", in, got, want)
		}
	}
}

// TestParseSkipsOnlyTheRefusedValue: text after a refused value on its line opens nothing, and a dotted key with
// more names than a header may have is still one finding.
func TestParseSkipsOnlyTheRefusedValue(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"string start after a float", "a = 1.5 \"\"\"\nb c\n", []string{"1:5", "2:3"}},
		{"bracket after a float", "a = 1.5 [\nb c\n", []string{"1:5", "2:3"}},
		{"brace after a word", "a = x {\nb c\n", []string{"1:5", "2:3"}},
		{"bracket after a refused string", "a = \"\\b\" [\nb c\n", []string{"1:6", "2:3"}},
		{"long dotted key", "a.b.c.d.e.f.g.h.i.j = [\n\"x\",\n]\nc d", []string{"1:1", "4:3"}},
		{"long dotted key with a broken name", "a.b.c.d.e.f.g.h.i. = 1\nc d", []string{"1:20", "2:3"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse("f.toml", []byte(c.in))
			var got []string
			for _, e := range errorList(t, err) {
				got = append(got, strconv.Itoa(e.Line)+":"+strconv.Itoa(e.Column))
			}
			if strings.Join(got, " ") != strings.Join(c.want, " ") {
				t.Errorf("findings at %v, want %v\n%v", got, c.want, err)
			}
		})
	}
}
