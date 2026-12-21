// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// tomlTestDir holds the TOML 1.0.0 cases of toml-test (https://github.com/toml-lang/toml-test) at the commit that
// docs/contribute/licenses.md names. files-toml-1.0.0 is the list of the suite. Every .toml file of the list is
// copied; the .json file of a valid case only when the case is inside the subset of decision 0020, that is, not in
// outsideSubset.
var tomlTestDir = filepath.Join("testdata", "toml-test")

// subsetRefusals are the findings that say a valid TOML file uses a form outside the subset (decision 0020), and
// how to write it. A valid file refused with any other finding is a parser bug: it misreads valid TOML.
var subsetRefusals = []string{
	"dotted key left of =",
	"inline tables are not supported",
	"strings over several lines are not supported",
	"a key cannot be a string over several lines",
	"keys in single quotes are not supported",
	"floats are not supported",
	"dates and times are not supported",
	"integers with a sign are not supported",
	"integers with an underscore are not supported",
	"integers with a base prefix (0x, 0o, 0b) are not supported",
	"lists inside a list are not supported",
	"a list holds only strings",
	// mirror refuses control characters other than tab in a string, also escaped ones, and empty keys; TOML 1.0.0
	// permits them, and no setting needs them (strings.go).
	"is a control character. A value is one line of text",
	"is the control character",
	"in a string. Remove it.",
	"empty key.",
}

// tomlTestCases returns the files of the list, valid and invalid, without the .json files.
func tomlTestCases(t testing.TB) (valid, invalid []string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tomlTestDir, "files-toml-1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range strings.Fields(string(data)) {
		switch {
		case strings.HasPrefix(name, "valid/") && strings.HasSuffix(name, ".toml"):
			valid = append(valid, name)
		case strings.HasPrefix(name, "invalid/") && strings.HasSuffix(name, ".toml"):
			invalid = append(invalid, name)
		case strings.HasSuffix(name, ".json"):
		default:
			t.Fatalf("files-toml-1.0.0 lists %s, neither a valid nor an invalid case", name)
		}
	}
	// The list at the pinned commit has 208 valid and 509 invalid cases; fewer means a file was not read.
	if len(valid) != 208 || len(invalid) != 509 {
		t.Fatalf("%d valid and %d invalid cases, want 208 and 509", len(valid), len(invalid))
	}
	return valid, invalid
}

func readCase(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tomlTestDir, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestTOMLTestInvalid: no file that TOML 1.0.0 calls invalid is accepted.
func TestTOMLTestInvalid(t *testing.T) {
	_, invalid := tomlTestCases(t)
	for _, name := range invalid {
		if _, err := Parse("case.toml", readCase(t, name)); err == nil {
			t.Errorf("%s: accepted an invalid file", name)
		}
	}
}

// TestTOMLTestValid: a valid file inside the subset has the values of the suite; a valid file outside the subset is
// refused with a finding that names the form and how to write it, never misread.
func TestTOMLTestValid(t *testing.T) {
	valid, _ := tomlTestCases(t)
	outside := map[string]bool{}
	for _, name := range outsideSubset {
		outside[name] = true
	}
	listed := 0
	for _, name := range valid {
		data := readCase(t, name)
		want, err := os.ReadFile(filepath.Join(tomlTestDir, filepath.FromSlash(strings.TrimSuffix(name, ".toml")+".json")))
		switch {
		case outside[name]:
			listed++
			if err == nil {
				t.Errorf("%s: a case outside the subset has a .json file", name)
			}
			checkSubsetRefusal(t, name, data)
		case err != nil:
			t.Errorf("%s: a case inside the subset has no .json file: %v", name, err)
		default:
			checkTOMLTestValues(t, name, data, want)
		}
	}
	if listed != len(outsideSubset) || len(valid)-listed != 72 {
		t.Errorf("%d of %d cases outside the subset are valid cases of the list, and %d are inside, want 72",
			listed, len(outsideSubset), len(valid)-listed)
	}
}

func checkTOMLTestValues(t *testing.T, name string, data, want []byte) {
	t.Helper()
	doc, err := Parse("case.toml", data)
	if err != nil {
		t.Errorf("%s: refused a valid file inside the subset:\n%v", name, err)
		return
	}
	var w any
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if got := tomlTestJSON(doc.Root()); !reflect.DeepEqual(got, w) {
		g, _ := json.Marshal(got)
		t.Errorf("%s: values differ from the suite\ngot  %s\nwant %s", name, g, want)
	}
}

func checkSubsetRefusal(t *testing.T, name string, data []byte) {
	t.Helper()
	_, err := Parse("case.toml", data)
	var list ErrorList
	if !errors.As(err, &list) {
		t.Errorf("%s: accepted a valid file outside the subset: %v", name, err)
		return
	}
	for _, e := range list {
		if !isSubsetRefusal(e.Msg) {
			t.Errorf("%s: a valid file outside the subset is refused with a finding that does not name the form:\n%v",
				name, e)
		}
	}
}

func isSubsetRefusal(msg string) bool {
	for _, s := range subsetRefusals {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// tomlTestJSON writes a table in the JSON form of toml-test: a table is an object, a list of tables an array of
// objects, and every other value {"type": ..., "value": ...} with the value as a string.
func tomlTestJSON(t *Table) map[string]any {
	out := map[string]any{}
	for _, k := range t.order {
		v := t.entries[k].val
		switch v.kind {
		case kindString:
			out[k] = typed("string", v.str)
		case kindInt:
			out[k] = typed("integer", strconv.FormatInt(v.num, 10))
		case kindBool:
			out[k] = typed("bool", strconv.FormatBool(v.flag))
		case kindList:
			list := make([]any, len(v.list))
			for i, s := range v.list {
				list[i] = typed("string", s)
			}
			out[k] = list
		case kindTable:
			out[k] = tomlTestJSON(v.table)
		case kindTables:
			list := make([]any, len(v.tables))
			for i, sub := range v.tables {
				list[i] = tomlTestJSON(sub)
			}
			out[k] = list
		}
	}
	return out
}

func typed(kind, value string) map[string]any { return map[string]any{"type": kind, "value": value} }
