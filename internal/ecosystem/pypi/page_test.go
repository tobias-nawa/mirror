// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParsePage(t *testing.T) {
	a := newAdapter(t)
	files, err := a.parsePage([]byte(requestsPage(t)), "requests")
	if err != nil {
		t.Fatal(err)
	}
	want := []distFile{
		{filename: "requests-0.2.0.tar.gz", version: "0.2.0", key: "0.2",
			source: filesURL + "requests-0.2.0.tar.gz", sha256: oldSum, size: 5533,
			uploaded: time.Date(2011, 2, 14, 8, 49, 42, 641660000, time.UTC)},
		{filename: "requests-2.34.2-py3-none-any.whl", version: "2.34.2", key: "2.34.2",
			source: filesURL + "requests-2.34.2-py3-none-any.whl", sha256: whlHash, requiresPython: ">=3.10",
			metadataSHA256: metaHash, size: 73075, uploaded: time.Date(2026, 5, 14, 19, 25, 26, 443000000, time.UTC)},
		{filename: "requests-2.34.2.tar.gz", version: "2.34.2", key: "2.34.2", source: filesURL + "requests-2.34.2.tar.gz",
			sha256: sdistSum, requiresPython: ">=3.10", yanked: true, yankedReason: "Yanked due to a bug",
			size: 142856, uploaded: time.Date(2026, 5, 14, 19, 25, 27, 735762000, time.UTC)},
	}
	if len(files) != len(want) {
		t.Fatalf("got %d files, want %d", len(files), len(want))
	}
	for i := range want {
		if files[i] != want[i] {
			t.Errorf("file %d =\n%+v\nwant\n%+v", i, files[i], want[i])
		}
	}
}

func TestParsePageErrors(t *testing.T) {
	ok := fileEntry("requests-1.0.tar.gz", oldSum, "2020-01-01T00:00:00Z")
	many := make([]entry, maxFiles+1)
	for i := range many {
		many[i] = entry{}
	}
	tests := []struct {
		name, doc string
		err       error
	}{
		{"not JSON", "<html>", errNotObject},
		{"array", "[]", errNotObject},
		{"null", "null", errNotObject},
		{"no meta", `{"name":"requests","files":[]}`, errAPIVersion},
		{"meta not object", `{"meta":1,"name":"requests","files":[]}`, errAPIVersion},
		{"api 2", `{"meta":{"api-version":"2.0"},"name":"requests","files":[]}`, errAPIVersion},
		{"api number", `{"meta":{"api-version":1.1},"name":"requests","files":[]}`, errAPIVersion},
		{"no name", `{"meta":{"api-version":"1.0"},"files":[]}`, errName},
		{"other name", pageDoc(t, "flask", ok), errName},
		{"no files", `{"meta":{"api-version":"1.0"},"name":"requests"}`, errFiles},
		{"files null", `{"meta":{"api-version":"1.0"},"name":"requests","files":null}`, errFiles},
		{"files object", `{"meta":{"api-version":"1.0"},"name":"requests","files":{}}`, errFiles},
		{"files of strings", `{"meta":{"api-version":"1.0"},"name":"requests","files":["a"]}`, errFiles},
		{"duplicate", pageDoc(t, "requests", ok, ok.with("url", filesURL+"other")), errDuplicate},
		{"too many", pageDoc(t, "requests", many...), errTooMany},
	}
	a := newAdapter(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := a.parsePage([]byte(tt.doc), "requests")
			if !errors.Is(err, tt.err) {
				t.Fatalf("error = %v, want %v", err, tt.err)
			}
		})
	}
}

func TestParsePageAccepts(t *testing.T) {
	a := newAdapter(t)
	for _, doc := range []string{
		`{"meta":{"api-version":"1.0"},"name":"Requests","files":[]}`,
		`{"meta":{"api-version":"1.4"},"name":"requests","files":[null, {}, {"filename":1}]}`,
	} {
		files, err := a.parsePage([]byte(doc), "requests")
		if err != nil || len(files) != 0 {
			t.Errorf("parsePage(%s) = %v, %v, want no files and no error", doc, files, err)
		}
	}
}

// TestParseEntry covers the per-file checks: an entry that cannot be checked is left out, a field that is
// missing or malformed gives the safe value.
func TestParseEntry(t *testing.T) {
	base := fileEntry("requests-1.0.tar.gz", oldSum, "2020-01-01T00:00:00Z")
	tests := []struct {
		name  string
		e     entry
		check func(distFile) bool
	}{
		{"no filename", base.with("filename", "<absent>"), nil},
		{"filename not a string", base.with("filename", 1), nil},
		{"other project", base.with("filename", "flask-1.0.tar.gz"), nil},
		{"no url", base.with("url", "<absent>"), nil},
		{"bad url", base.with("url", "https://user:pw@example.org/x"), nil},
		{"requires-python with a quote", base.with("requires-python", `>="3"`), nil},
		{"requires-python not a string", base.with("requires-python", 3), nil},
		{"requires-python too long", base.with("requires-python", strings.Repeat(">", maxRequiresPythonLen+1)), nil},
		{"no hashes", base.with("hashes", "<absent>"), func(f distFile) bool { return f.sha256 == "" }},
		{"md5 only", base.with("hashes", map[string]any{"md5": "x"}), func(f distFile) bool { return f.sha256 == "" }},
		{"short hash", base.with("hashes", map[string]any{"sha256": "abc"}), func(f distFile) bool { return f.sha256 == "" }},
		{"hash not hex", base.with("hashes", map[string]any{"sha256": strings.Repeat("g", 64)}),
			func(f distFile) bool { return f.sha256 == "" }},
		{"hash upper case", base.with("hashes", map[string]any{"sha256": strings.ToUpper(oldSum)}),
			func(f distFile) bool { return f.sha256 == oldSum }},
		{"core-metadata true", base.with("core-metadata", true), func(f distFile) bool { return f.metadataSHA256 == "" }},
		{"dist-info-metadata fallback", base.with("core-metadata", "<absent>").
			with("dist-info-metadata", map[string]any{"sha256": metaHash}),
			func(f distFile) bool { return f.metadataSHA256 == metaHash }},
		{"core-metadata wins", base.with("core-metadata", map[string]any{"sha256": metaHash}).
			with("dist-info-metadata", map[string]any{"sha256": oldSum}),
			func(f distFile) bool { return f.metadataSHA256 == metaHash }},
		{"no metadata with a query", base.with("url", filesURL+"x.tar.gz?a=b").
			with("core-metadata", map[string]any{"sha256": metaHash}),
			func(f distFile) bool { return f.metadataSHA256 == "" && f.source == filesURL+"x.tar.gz?a=b" }},
		{"no upload-time", base.with("upload-time", "<absent>"), func(f distFile) bool { return f.uploaded.IsZero() }},
		{"upload-time with offset", base.with("upload-time", "2020-01-01T00:00:00+01:00"),
			func(f distFile) bool { return f.uploaded.IsZero() }},
		{"upload-time 7 digits", base.with("upload-time", "2020-01-01T00:00:00.1234567Z"),
			func(f distFile) bool { return f.uploaded.IsZero() }},
		{"upload-time month 13", base.with("upload-time", "2020-13-01T00:00:00Z"),
			func(f distFile) bool { return f.uploaded.IsZero() }},
		{"upload-time not a string", base.with("upload-time", 1),
			func(f distFile) bool { return f.uploaded.IsZero() }},
		{"no size", base.with("size", "<absent>"), func(f distFile) bool { return f.size == -1 }},
		{"negative size", base.with("size", -1), func(f distFile) bool { return f.size == -1 }},
		{"fractional size", base.with("size", 1.5), func(f distFile) bool { return f.size == -1 }},
		{"size string", base.with("size", "5"), func(f distFile) bool { return f.size == -1 }},
		{"yanked true", base.with("yanked", true), func(f distFile) bool { return f.yanked && f.yankedReason == "" }},
		{"yanked empty", base.with("yanked", ""), func(f distFile) bool { return !f.yanked }},
		{"yanked null", base.with("yanked", nil), func(f distFile) bool { return !f.yanked }},
		{"yanked number", base.with("yanked", 1), func(f distFile) bool { return f.yanked && f.yankedReason == "" }},
		{"yanked reason", base.with("yanked", " bad\x1b[31m\u202e  "),
			func(f distFile) bool { return f.yanked && f.yankedReason == "bad [31m" }},
		{"requires-python null", base.with("requires-python", nil), func(f distFile) bool { return f.requiresPython == "" }},
	}
	a := newAdapter(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := json.Marshal(tt.e)
			if err != nil {
				t.Fatal(err)
			}
			var e map[string]json.RawMessage
			if err := json.Unmarshal(raw, &e); err != nil {
				t.Fatal(err)
			}
			f, ok := a.parseEntry("requests", e)
			if tt.check == nil {
				if ok {
					t.Fatalf("parseEntry accepted %s", raw)
				}
				return
			}
			if !ok || !tt.check(f) {
				t.Fatalf("parseEntry(%s) = %+v, %v", raw, f, ok)
			}
		})
	}
}

func TestResolveSource(t *testing.T) {
	tests := []struct{ in, want string }{
		{filesURL + "x.whl", filesURL + "x.whl"},
		{filesURL + "x.whl#sha256=abc", filesURL + "x.whl"},
		{"HTTP://example.org/x.whl", "http://example.org/x.whl"},
		{"../../packages/x.whl", "../packages/x.whl"},
		{"../../packages/x.whl?v=1#sha256=abc", "../packages/x.whl?v=1"},
		{"x.whl", "foo/x.whl"},
		{"./a/../x%20y.whl", "foo/x%20y.whl"},
		{"./a/../x%2Fy.whl", ""},
		{"%2e%2e/%2e%2e/%2e%2e/admin/x.tar.gz", ""},
		{"%2E./x.tar.gz", ""},
		{"..%2F..%2F..%2Fadmin%2Fx.tar.gz", ""},
		{"..%5c..%5cx.tar.gz", ""},
		{"..\\..\\x.tar.gz", ""},
		{"", ""},
		{"../../../x.whl", ""},
		{"..", ""},
		{"../x.whl", "x.whl"},
		{"../..", ""},
		{"/packages/x.whl", ""},
		{"//evil.example/x.whl", ""},
		{"ftp://example.org/x.whl", ""},
		{"https:///x.whl", ""},
		{"https://user@example.org/x.whl", ""},
		{"mailto:a@example.org", ""},
		{"https://example.org/\x00", ""},
		{"#sha256=abc", ""},
		{"https://example.org/" + strings.Repeat("a", maxURLLen), ""},
	}
	for _, tt := range tests {
		got, ok := resolveSource("foo", tt.in)
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("resolveSource(%q) = %q, %v, want %q", tt.in, got, ok, tt.want)
		}
	}
}

func TestPrintable(t *testing.T) {
	tests := []struct {
		in    string
		limit int
		want  string
	}{
		{"plain", 10, "plain"},
		{"caf\u00e9", 10, "caf\u00e9"},
		{"caf\u00e9", 4, "caf"},
		{"a\x00b\u200bc\xffd", 20, "a b c d"},
		{"  x  ", 10, "x"},
	}
	for _, tt := range tests {
		if got := printable(tt.in, tt.limit); got != tt.want {
			t.Errorf("printable(%q, %d) = %q, want %q", tt.in, tt.limit, got, tt.want)
		}
	}
}
