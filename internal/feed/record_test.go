// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseRecordFields(t *testing.T) {
	t.Parallel()
	data := rec(
		`"schema_version":"1.7.3"`,
		`"published":"2025-09-08T17:11:19Z"`,
		`"withdrawn":"2025-10-01T00:00:00.5Z"`,
		`"aliases":["GHSA-2v46-p5h4-248w"]`,
		`"summary":"Malicious code in chalk (npm)"`,
		`"database_specific":{"n":1e999999,"deep":[[[{"x":null}]]]}`,
		`"a_field_from_a_later_schema":{"x":[1,2,3]}`,
		affected("npm", "chalk", `"versions":["5.6.1"]`, ranges("SEMVER", "introduced:0", "fixed:6.0.0"),
			`"ecosystem_specific":{"k":true}`),
	)
	r, err := ParseRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "MAL-2025-1" || !slices.Equal(r.Aliases, []string{"GHSA-2v46-p5h4-248w"}) {
		t.Errorf("id %q aliases %q", r.ID, r.Aliases)
	}
	times := map[string][2]time.Time{
		"modified":  {r.Modified, time.Date(2025, 9, 12, 1, 13, 34, 0, time.UTC)},
		"published": {r.Published, time.Date(2025, 9, 8, 17, 11, 19, 0, time.UTC)},
		"withdrawn": {r.Withdrawn, time.Date(2025, 10, 1, 0, 0, 0, 5e8, time.UTC)},
	}
	for name, got := range times {
		if !got[0].Equal(got[1]) {
			t.Errorf("%s = %v, want %v", name, got[0], got[1])
		}
	}
	want := Affected{
		Ecosystem: "npm", Name: "chalk", Versions: []string{"5.6.1"},
		Ranges: []Range{{Type: RangeSemver, Events: []Event{{Introduced, "0"}, {Fixed, "6.0.0"}}}},
	}
	if len(r.Affected) != 1 || !equalAffected(r.Affected[0], want) {
		t.Errorf("affected = %+v, want %+v", r.Affected, want)
	}
}

func equalAffected(a, b Affected) bool {
	return a.Ecosystem == b.Ecosystem && a.Name == b.Name && slices.Equal(a.Versions, b.Versions) &&
		slices.EqualFunc(a.Ranges, b.Ranges, func(x, y Range) bool {
			return x.Type == y.Type && slices.Equal(x.Events, y.Events)
		})
}

func TestParseRecordAccepts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		data []byte
	}{
		{"minimal", rec()},
		{"no schema version is 1.0.0", rec(`"affected":[]`)},
		{"later minor schema version", rec(`"schema_version":"1.99.0"`)},
		{"affected without package", rec(`"affected":[{"ranges":[{"type":"GIT","repo":"r","events":[{"introduced":"0"}]}]}]`)},
		{"all range types", rec(affected("PyPI", "x", ranges("ECOSYSTEM", "introduced:0", "last_affected:1.0")))},
		{"limit events", rec(affected("npm", "x", ranges("SEMVER", "introduced:1.0.0", "limit:2.0.0", "limit:*")))},
		{"Cyrillic look-alike name", rec(affected("NuGet", "Gun\u0430.Forms.Net", `"versions":["1.0.0"]`))},
		{"whitespace around the value", []byte(" \n" + string(rec()) + "\n ")},
		{"exact size limit", padTo(rec(), MaxRecordSize)},
		{"nesting at the limit", rec(`"database_specific":` + nest(maxDepth-1))},
		{"key differs in case from a known key", rec(`"ID":"GHSA-1"`, `"Affected":7`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseRecord(tt.data); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// padTo pads a record with a database_specific string to exactly n bytes.
func padTo(data []byte, n int) []byte {
	pad := n - len(data) - len(`,"database_specific":""`)
	return append(data[:len(data)-1], []byte(`,"database_specific":"`+strings.Repeat("a", pad)+`"}`)...)
}

// nest returns n nested arrays around a number: the value has depth n.
func nest(n int) string {
	return strings.Repeat("[", n) + "1" + strings.Repeat("]", n)
}

func TestParseRecordRefuses(t *testing.T) {
	t.Parallel()
	checkRefused(t, []refusal{
		{"over the size limit", padTo(rec(), MaxRecordSize+1), "limit is"},
		{"invalid UTF-8", rec(`"summary":"a` + "\xff" + `"`), "UTF-8"},
		{"empty", []byte{}, "not valid JSON"},
		{"not JSON", []byte("MAL-1"), "not valid JSON"},
		{"truncated", rec()[:20], "not valid JSON"},
		{"two values", append(rec(), rec()...), "after the JSON value"},
		{"trailing comma", []byte(`{"id":"MAL-1",}`), "not valid JSON"},
		{"too deep", rec(`"database_specific":` + nest(maxDepth)), "deeper than"},
		{"duplicate id", rec(`"id":"GHSA-1"`), "duplicate key"},
		{"duplicate nested key", rec(affected("npm", "a", `"versions":[]`, `"versions":["1"]`)), "duplicate key"},
		{"duplicate key in database_specific", rec(`"database_specific":{"a":1,"a":2}`), "duplicate key"},
		{"duplicate key after unescaping", rec(`"modifi\u0065d":"2025-01-01T00:00:00Z"`), "duplicate key"},
		{"top level array", []byte(`[` + string(rec()) + `]`), "not an object"},
		{"top level null", []byte(`null`), "null"},
		{"top level string", []byte(`"MAL-1"`), "not an object"},
		{"no id", []byte(`{"modified":"2025-01-01T00:00:00Z"}`), "has no id"},
		{"id only in another case", []byte(`{"ID":"MAL-1","modified":"2025-01-01T00:00:00Z"}`), "has no id"},
		{"id is a number", []byte(`{"id":1,"modified":"2025-01-01T00:00:00Z"}`), "id is not a string"},
		{"id is null", []byte(`{"id":null,"modified":"2025-01-01T00:00:00Z"}`), "id is not a string"},
		{"id with a slash", []byte(`{"id":"npm/MAL-1","modified":"2025-01-01T00:00:00Z"}`), "id has a character"},
		{"id is dot dot", []byte(`{"id":"..","modified":"2025-01-01T00:00:00Z"}`), "id has a character"},
		{"id with a lone surrogate", []byte(`{"id":"MAL-\ud800","modified":"2025-01-01T00:00:00Z"}`), "id has a character"},
		{"id too long", []byte(`{"id":"MAL-` + strings.Repeat("1", maxIDLen) + `","modified":"2025-01-01T00:00:00Z"}`), "longer than"},
		{"no modified", []byte(`{"id":"MAL-1"}`), "no modified time"},
		{"modified with offset", []byte(`{"id":"MAL-1","modified":"2025-01-01T00:00:00+01:00"}`), "not a time in UTC"},
		{"modified not a time", []byte(`{"id":"MAL-1","modified":"yesterdayZ"}`), "not an RFC 3339 time"},
		{"modified is a number", []byte(`{"id":"MAL-1","modified":1}`), "modified is not a string"},
		{"published not a time", rec(`"published":"2025-13-01T00:00:00Z"`), "published is not an RFC 3339"},
		{"withdrawn is an object", rec(`"withdrawn":{}`), "withdrawn is not a string"},
		{"schema version 2", rec(`"schema_version":"2.0.0"`), "schema version"},
		{"schema version is a number", rec(`"schema_version":1`), "schema_version is not a string"},
		{"aliases is a string", rec(`"aliases":"GHSA-1"`), "aliases is not an array"},
		{"alias is a number", rec(`"aliases":[1]`), "aliases[0] is not a string"},
		{"alias with a space", rec(`"aliases":["GHSA 1"]`), "aliases[0] has a character"},
		{"too many aliases", rec(`"aliases":[` + repeat(`"A-1"`, maxAliases+1) + `]`), "the limit is"},
	})
}

func TestParseRecordRefusesAffected(t *testing.T) {
	t.Parallel()
	checkRefused(t, []refusal{
		{"affected is an object", rec(`"affected":{}`), "affected is not an array"},
		{"affected is null", rec(`"affected":null`), "affected is not an array"},
		{"affected element is a string", rec(`"affected":["npm"]`), "affected[0] is not an object"},
		{"affected element is null", rec(`"affected":[null]`), "affected[0] is null"},
		{"too many affected", rec(`"affected":[` + repeat(`{}`, maxAffected+1) + `]`), "the limit is"},
		{"package is a string", rec(`"affected":[{"package":"npm/chalk"}]`), "package is not an object"},
		{"package without name", rec(`"affected":[{"package":{"ecosystem":"npm"}}]`), "both ecosystem and name"},
		{"package without ecosystem", rec(`"affected":[{"package":{"name":"a"}}]`), "both ecosystem and name"},
		{"ecosystem is a number", rec(`"affected":[{"package":{"ecosystem":1,"name":"a"}}]`), "ecosystem is not a string"},
		{"truncated array", rec(`"aliases":["A-1"`), "not valid JSON"},
		{"name is a number", rec(`"affected":[{"package":{"ecosystem":"npm","name":1}}]`), "name is not a string"},
		{"empty name", rec(affected("npm", "")), "name is empty"},
		{"name with a control character", rec(`"affected":[{"package":{"ecosystem":"npm","name":"a\u0000b"}}]`), "control character"},
		{"name with a lone surrogate", rec(`"affected":[{"package":{"ecosystem":"npm","name":"a\udc00"}}]`), "U+FFFD"},
		{"name too long", rec(affected("npm", strings.Repeat("a", maxNameLen+1))), "longer than"},
		{"empty ecosystem", rec(affected("", "a")), "ecosystem is empty"},
	})
}

// TestParseRecordKeepsBrokenElement checks that an element with a valid package and any other error keeps the
// package, with Err set and Check answering NotEvaluated, and that the other elements of the record stay.
func TestParseRecordKeepsBrokenElement(t *testing.T) {
	t.Parallel()
	tests := []refusal{
		{"versions is a string", rec(affected("npm", "a", `"versions":"1.0.0"`)), "versions is not an array"},
		{"version is a number", rec(affected("npm", "a", `"versions":[1]`)), "versions[0] is not a string"},
		{"version is null", rec(affected("npm", "a", `"versions":[null]`)), "versions[0] is not a string"},
		{"empty version", rec(affected("npm", "a", `"versions":[""]`)), "versions[0] is empty"},
		{"version with a newline", rec(affected("npm", "a", `"versions":["1.0\n"]`)), "control character"},
		{"version too long", rec(affected("npm", "a", `"versions":["`+strings.Repeat("1", maxVersionLen+1)+`"]`)), "longer than"},
		{"too many versions", rec(affected("npm", "a", `"versions":[`+repeat(`"1"`, maxVersions+1)+`]`)), "the limit is"},
		{"ranges is an object", rec(affected("npm", "a", `"ranges":{}`)), "ranges is not an array"},
		{"too many ranges", rec(affected("npm", "a", `"ranges":[`+repeat(`{"type":"SEMVER","events":[{"introduced":"0"}]}`, maxRanges+1)+`]`)), "the limit is"},
		{"range is a string", rec(affected("npm", "a", `"ranges":["SEMVER"]`)), "ranges[0] is not an object"},
		{"range without type", rec(affected("npm", "a", `"ranges":[{"events":[{"introduced":"0"}]}]`)), "type is missing"},
		{"range type unknown", rec(affected("npm", "a", ranges("PEP440", "introduced:0"))), "type is missing or not"},
		{"range type in lower case", rec(affected("npm", "a", ranges("semver", "introduced:0"))), "type is missing or not"},
		{"range type is a number", rec(affected("npm", "a", `"ranges":[{"type":1,"events":[]}]`)), "type is not a string"},
		{"GIT range without repo", rec(affected("npm", "a", `"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]`)), "without a repo"},
		{"GIT range with a numeric repo", rec(affected("npm", "a", `"ranges":[{"type":"GIT","repo":1,"events":[{"introduced":"0"}]}]`)), "without a repo"},
		{"no events", rec(affected("npm", "a", ranges("SEMVER"))), "no introduced event"},
		{"events is an object", rec(affected("npm", "a", `"ranges":[{"type":"SEMVER","events":{}}]`)), "events is not an array"},
		{"too many events", rec(affected("npm", "a", `"ranges":[{"type":"SEMVER","events":[`+repeat(`{"introduced":"0"}`, maxEvents+1)+`]}]`)), "the limit is"},
		{"no introduced event", rec(affected("npm", "a", ranges("SEMVER", "fixed:1.0.0"))), "no introduced event"},
		{"fixed and last_affected", rec(affected("npm", "a", ranges("SEMVER", "introduced:0", "fixed:2.0.0", "last_affected:1.0.0"))), "both fixed and last_affected"},
		{"event with two kinds", rec(affected("npm", "a", `"ranges":[{"type":"SEMVER","events":[{"introduced":"0","fixed":"1.0.0"}]}]`)), "exactly one"},
		{"empty event", rec(affected("npm", "a", `"ranges":[{"type":"SEMVER","events":[{}]}]`)), "exactly one"},
		{"event of unknown kind", rec(affected("npm", "a", ranges("SEMVER", "introduced:0", "patched:1.0.0"))), "unknown event kind"},
		{"event version is a number", rec(affected("npm", "a", `"ranges":[{"type":"SEMVER","events":[{"introduced":0}]}]`)), "introduced is not a string"},
		{"event version is empty", rec(affected("npm", "a", ranges("SEMVER", "introduced:"))), "introduced is empty"},
		{"event is a string", rec(affected("npm", "a", `"ranges":[{"type":"SEMVER","events":["introduced"]}]`)), "events[0] is not an object"},
	}
	good := `{"package":{"ecosystem":"npm","name":"evil"},"versions":["1.0.0"]}`
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Each test record ends with its one affected element; add a valid one after it.
			end := bytes.LastIndex(tt.data, []byte("}]}"))
			data := append(tt.data[:end:end], []byte("},"+good+"]}")...)
			r, err := ParseRecord(data)
			if err != nil {
				t.Fatal(err)
			}
			es := r.Malware(time.Now())
			if len(es) != 2 || es[1].Name != "evil" || es[1].Err != nil || es[1].Check("1.0.0") != Reported {
				t.Fatalf("entries %+v", es)
			}
			e := es[0]
			if e.Err == nil || !strings.HasPrefix(e.Err.Error(), "feed: record MAL-2025-1: affected[0]") ||
				!strings.Contains(e.Err.Error(), tt.want) {
				t.Fatalf("error %v, want it to contain %q", e.Err, tt.want)
			}
			if e.Name != "a" || len(e.Versions) != 0 || len(e.Ranges) != 0 || e.Check("1.0.0") != NotEvaluated {
				t.Errorf("broken entry %+v", e)
			}
		})
	}
}

func TestParseRecordRefusesBrokenElementWithoutPackage(t *testing.T) {
	t.Parallel()
	checkRefused(t, []refusal{{
		"GIT element without repo",
		rec(`"affected":[{"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]},` +
			`{"package":{"ecosystem":"npm","name":"evil"},"versions":["1.0.0"]}]`),
		"affected[0].ranges[0] is a GIT range without a repo",
	}})
}

// refusal is a record that ParseRecord must refuse, and a part of the error it must give.
type refusal struct {
	name string
	data []byte
	want string
}

func checkRefused(t *testing.T, tests []refusal) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := ParseRecord(tt.data)
			if err == nil {
				t.Fatalf("accepted: %+v", r)
			}
			if !strings.HasPrefix(err.Error(), "feed: record") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q, want it to contain %q", err, tt.want)
			}
		})
	}
}
