// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"errors"
	"log/slog"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestParseQuery(t *testing.T) {
	t.Parallel()
	known := []string{"version", "name", "limit"}
	for raw, want := range map[string]string{
		"":                                      "",
		"version=v2.0.0+incompatible":           "",
		"name=%40scope%2Fpkg&version=1":         "",
		"name=a%2bb":                            "",
		"unknown=1":                             ProblemInvalidRequest,
		"name=a&name=b":                         ProblemInvalidRequest,
		"name":                                  ProblemInvalidRequest,
		"=1":                                    ProblemInvalidRequest,
		"na%zzme=1":                             ProblemInvalidRequest,
		"name=%4":                               ProblemInvalidRequest,
		"name=%ff":                              ProblemInvalidRequest,
		"name=%0a":                              ProblemInvalidRequest,
		"name=%c2%85":                           ProblemInvalidRequest,
		"name=" + strings.Repeat("a", maxQuery): ProblemInvalidRequest,
	} {
		_, err := ParseQuery(raw, known...)
		if codeOf(err) != want {
			t.Errorf("%.40q: %v", raw, err)
		}
	}
	q, err := ParseQuery("version=v2.0.0+incompatible&name=%40s%2Fp", known...)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := q.Text("version", 64, nil); v != "v2.0.0+incompatible" {
		t.Errorf("a plus sign became %q", v)
	}
	if v, _ := q.Text("name", 64, nil); v != "@s/p" || !q.Has("name") || q.Has("limit") {
		t.Errorf("name %q", v)
	}
}

// TestUnknownParameterEcho: the name of an unknown parameter goes back only when it has the form of a parameter
// of the API; the detail of a bad value never holds the value.
func TestUnknownParameterEcho(t *testing.T) {
	t.Parallel()
	for raw, echo := range map[string]bool{
		"unknown_name=1":               true,
		"Unknown=1":                    false,
		"%3Cscript%3E=1":               false,
		strings.Repeat("a", 33) + "=1": false,
		"name%20x=1":                   false,
		"\u00e9t\u00e9=1":              false,
		"name=%3Cscript%3E%0a":         true,
		"name=%ff":                     true,
		"name=%3Cscript%3E%zz":         true,
	} {
		_, err := ParseQuery(raw, "name")
		var p *Problem
		if !errors.As(err, &p) || p.Code != ProblemInvalidRequest {
			t.Fatalf("%q: %v", raw, err)
		}
		key, _, _ := strings.Cut(raw, "=")
		if strings.Contains(p.Detail, "script") || strings.Contains(p.Detail, "%3C") ||
			strings.Contains(p.Detail, "%ff") || strings.Contains(p.Detail, "\u00e9") ||
			strings.Contains(p.Detail, key) != echo {
			t.Errorf("%q: %q", raw, p.Detail)
		}
	}
}

func TestQueryGetters(t *testing.T) {
	t.Parallel()
	q, err := ParseQuery("s=abc&e=b&n=42&b=true&f=false&tm=2026-12-18T14:05:00Z&bad=x&neg=-1&lead=007"+
		"&tl=2026-12-18T14:05:00%2B01:00", "s", "e", "n", "b", "f", "tm", "bad", "neg", "lead", "tl")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^[a-z]+$`)
	if v, err := q.Text("s", 3, re); v != "abc" || err != nil {
		t.Errorf("Text: %q %v", v, err)
	}
	for name, err := range map[string]error{
		"text too long": second(q.Text("s", 2, nil)),
		"text pattern":  second(q.Text("n", 9, re)),
		"enum":          second(q.Enum("bad", "a", "a", "b")),
		"int not a num": second(q.Int("bad", 0, 9, 0)),
		"int too small": second(q.Int("neg", 0, 9, 0)),
		"int too large": second(q.Int("n", 0, 9, 0)),
		"int zeros":     second(q.Int("lead", 0, 9, 0)),
		"bool":          third(q.Bool("bad")),
		"time":          second(q.Time("bad")),
		"time not utc":  second(q.Time("tl")),
	} {
		if codeOf(err) != ProblemInvalidRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestQueryValues(t *testing.T) {
	t.Parallel()
	q, err := ParseQuery("e=b&n=42&b=true&f=false&tm=2026-12-18T14:05:00Z", "e", "n", "b", "f", "tm")
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := q.Text("missing", 3, nil); v != "" {
		t.Error("a missing text")
	}
	if v, _ := q.Enum("e", "a", "a", "b"); v != "b" {
		t.Error("enum")
	}
	if v, _ := q.Enum("missing", "a", "a", "b"); v != "a" {
		t.Error("enum default")
	}
	if v, _ := q.Int("n", 0, 100, 1); v != 42 {
		t.Error("int")
	}
	if v, _ := q.Int("missing", 0, 100, 7); v != 7 {
		t.Error("int default")
	}
	if v, set, _ := q.Bool("b"); !v || !set {
		t.Error("bool true")
	}
	if v, set, _ := q.Bool("f"); v || !set {
		t.Error("bool false")
	}
	if _, set, _ := q.Bool("missing"); set {
		t.Error("bool missing")
	}
	if v, _ := q.Time("tm"); !v.Equal(time.Date(2026, 12, 18, 14, 5, 0, 0, time.UTC)) {
		t.Errorf("time %v", v)
	}
	if v, _ := q.Time("missing"); !v.IsZero() {
		t.Error("time missing")
	}
}

func second[T any](_ T, err error) error { return err }

func third[A, B any](_ A, _ B, err error) error { return err }

// listOf returns n items whose sort key repeats, so the id decides the order inside a key.
func listOf(n int) []sortable[string] {
	var out []sortable[string]
	for i := range n {
		id := sortKeyInt(int64(i))
		out = append(out, sortable[string]{key: sortKeyInt(int64(i / 3)), id: id, item: strconv.Itoa(i)})
	}
	return out
}

func TestPaging(t *testing.T) {
	t.Parallel()
	for _, desc := range []bool{false, true} {
		var seen []string
		cursor := ""
		for range 10 {
			raw := "limit=4"
			if cursor != "" {
				raw += "&cursor=" + cursor
			}
			q, err := ParseQuery(raw, "limit", "cursor")
			if err != nil {
				t.Fatal(err)
			}
			p, err := q.Page(MaxPageSize, "state=active")
			if err != nil {
				t.Fatal(err)
			}
			page, err := pageOf(listOf(10), desc, p)
			if err != nil {
				t.Fatal(err)
			}
			seen = append(seen, page.Items...)
			if cursor = page.Next; cursor == "" {
				break
			}
		}
		if len(seen) != 10 || (desc && seen[0] != "9") || (!desc && seen[0] != "0") {
			t.Errorf("desc %v: %v", desc, seen)
		}
	}
}

func TestPageLimits(t *testing.T) {
	t.Parallel()
	q, _ := ParseQuery("")
	if p, err := q.Page(50, ""); err != nil || p.Limit != 50 {
		t.Errorf("default limit with a smaller max: %+v %v", p, err)
	}
	if p, _ := q.Page(MaxPageSize, ""); p.Limit != DefaultPageSize {
		t.Errorf("default limit %d", p.Limit)
	}
	q, _ = ParseQuery("limit=500", "limit")
	if p, _ := q.Page(MaxPageSize, ""); p.Limit != MaxPageSize {
		t.Errorf("limit 500: %d", p.Limit)
	}
	q, _ = ParseQuery("limit=501", "limit")
	if _, err := q.Page(MaxPageSize, ""); codeOf(err) != ProblemInvalidRequest {
		t.Errorf("limit 501: %v", err)
	}
	// A cursor past the last item gives an empty page.
	var b [8]byte
	p := PageRequest{Limit: 2, After: cursorPos{set: true, key: "~", id: "~"}, binding: b}
	if page, err := pageOf(listOf(3), false, p); err != nil || len(page.Items) != 0 || page.Next != "" {
		t.Errorf("past the end: %+v %v", page, err)
	}
}

// TestPageLongKey: a key or an id that a cursor cannot hold fails the page that would make the cursor, never the
// request that sends it back. A key at the bound still pages.
func TestPageLongKey(t *testing.T) {
	t.Parallel()
	a := &API{logger: slog.New(slog.DiscardHandler)}
	fit, over := strings.Repeat("k", maxCursorPart), strings.Repeat("k", maxCursorPart+1)
	for _, c := range []struct {
		name, key, id string
		fails         bool
	}{
		{"key at the bound", fit, "1", false},
		{"id at the bound", "k", fit, false},
		{"key over the bound", over, "1", true},
		{"id over the bound", "k", over, true},
	} {
		all := []sortable[string]{{key: c.key, id: c.id, item: "a"}, {key: c.key + "~", id: "2", item: "b"}}
		q, _ := ParseQuery("limit=1", "limit")
		first, err := q.Page(MaxPageSize, "")
		if err != nil {
			t.Fatal(err)
		}
		page, err := listPage(a, all, false, first)
		if c.fails {
			if codeOf(err) != ProblemInternal || page.Next != "" {
				t.Errorf("%s: %+v %v", c.name, page, err)
			}
			continue
		}
		if err != nil || page.Next == "" {
			t.Fatalf("%s: %+v %v", c.name, page, err)
		}
		q, err = ParseQuery("cursor="+page.Next, "cursor")
		if err != nil {
			t.Fatal(err)
		}
		if p, err := q.Page(MaxPageSize, ""); err != nil || p.After.key != c.key || p.After.id != c.id {
			t.Errorf("%s: the cursor does not come back: %+v %v", c.name, p.After, err)
		}
	}
}

func TestCursorRefused(t *testing.T) {
	t.Parallel()
	var b, other [8]byte
	other[0] = 1
	good := encodeCursor(b, "k", "i")
	if pos, err := decodeCursor(good, b); err != nil || pos.key != "k" || pos.id != "i" {
		t.Fatalf("%+v %v", pos, err)
	}
	long := strings.Repeat("a", maxCursorPart+1)
	for name, c := range map[string]string{
		"empty":         "",
		"too long":      strings.Repeat("A", maxCursor+1),
		"not base64":    "!!",
		"short":         "AQ",
		"other binding": encodeCursor(other, "k", "i"),
		"version":       "Ag" + good[2:],
		"no id":         encodeCursor(b, "k", ""),
		"long key":      encodeCursor(b, long, "i"),
		"trailing":      encodeCursor(b, "k", "i") + "AA",
		"control key":   encodeCursor(b, "k\n", "i"),
		"control id":    encodeCursor(b, "k", "i\x7f"),
		"not UTF-8":     encodeCursor(b, "\xff", "i"),
		"cut":           good[:len(good)-2],
	} {
		if _, err := decodeCursor(c, b); codeOf(err) != ProblemInvalidRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
	q, _ := ParseQuery("cursor="+encodeCursor(other, "k", "i"), "cursor")
	if _, err := q.Page(MaxPageSize, "x"); codeOf(err) != ProblemInvalidRequest {
		t.Errorf("a cursor of another list: %v", err)
	}
}

func TestSortKeys(t *testing.T) {
	t.Parallel()
	if sortKeyInt(-5) != strings.Repeat("0", 20) || len(sortKeyInt(1<<62)) != 20 {
		t.Error("sortKeyInt")
	}
	a, b := time.Unix(9, 0), time.Unix(10, 0)
	if sortKeyTime(a) >= sortKeyTime(b) {
		t.Error("sortKeyTime does not sort like the time")
	}
}

// FuzzParseQuery reads any query without a panic; every value it returns is UTF-8 without control characters.
// FuzzParseQuery reads any query without a panic. A query it accepts has known names only, each once, and every
// value is text that url.PathUnescape gives too, with "+" kept as a plus sign.
func FuzzParseQuery(f *testing.F) {
	for _, s := range []string{"a=1&b=2", "a=%41", "a=v1+x", "a=%", "a", "b=1&b=2", "a=%c3%a9", "a=1&a=2", "c=1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		q, err := ParseQuery(raw, "a", "b")
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for part := range strings.SplitSeq(raw, "&") {
			if raw == "" {
				break
			}
			k, v, _ := strings.Cut(part, "=")
			key, kerr := url.PathUnescape(k)
			val, verr := url.PathUnescape(v)
			if kerr != nil || verr != nil || (key != "a" && key != "b") || seen[key] || q.v[key] != val {
				t.Fatalf("%q: %q=%q gave %q", raw, key, val, q.v[key])
			}
			seen[key] = true
		}
		if len(seen) != len(q.v) {
			t.Errorf("%q: %d values for %d names", raw, len(q.v), len(seen))
		}
		for _, v := range q.v {
			if !utf8.ValidString(v) || strings.IndexFunc(v, isControl) >= 0 {
				t.Errorf("%q gave %q", raw, v)
			}
		}
	})
}

// FuzzDecodeCursor reads any cursor without a panic; one it accepts encodes back to itself and holds text only.
func FuzzDecodeCursor(f *testing.F) {
	var b [8]byte
	f.Add(encodeCursor(b, "00000000000000000001", "x"))
	f.Add("AQAAAAAAAAAAAQFhAWI")
	f.Fuzz(func(t *testing.T, s string) {
		pos, err := decodeCursor(s, b)
		if err != nil {
			return
		}
		if !isText(pos.key) || !isText(pos.id) {
			t.Errorf("%q decodes to %+v", s, pos)
		}
		if again := encodeCursor(b, pos.key, pos.id); again != s {
			t.Errorf("%q decodes to %+v, which encodes to %q", s, pos, again)
		}
	})
}

// FuzzEntryRequestParts checks the two parsers of client text in a change of an entry: an id is a file id, a
// positive number, or refused; If-Match passes only one quoted ETag, unchanged.
func FuzzEntryRequestParts(f *testing.F) {
	for _, s := range []string{"1", "f0123", "0", "-1", "9223372036854775808", "a/b", `"0123abcd"`, "*", `W/"a"`, ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		id, file, err := parseEntryID(s)
		if err == nil && (file != strings.HasPrefix(s, "f") || (!file && id < 1)) {
			t.Fatalf("%q: id %d, file %v", s, id, file)
		}
		tag, err := ifMatch([]string{s})
		if err == nil && (tag != s || !strings.HasPrefix(s, `"`) || !strings.HasSuffix(s, `"`)) {
			t.Fatalf("%q passes as %q", s, tag)
		}
	})
}

func TestSortKeyText(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", maxCursorPart-1) + "\u00e9b"
	if got := sortKeyText(long); len(got) != maxCursorPart-1 || sortKeyText("ab") != "ab" {
		t.Errorf("%d bytes", len(got))
	}
}

func TestEntryEdges(t *testing.T) {
	t.Parallel()
	x := newEntriesTest(t)
	ctx := addrCtx("192.0.2.1")
	if _, err := x.api.GetEntry(ctx, x.read, DenyList, "a/b"); codeOf(err) != ProblemInvalidRequest {
		t.Errorf("a bad id: %v", err)
	}
	long := "prefix=" + strings.Repeat("a", maxPrefix+1)
	if _, err := x.api.ListEntries(ctx, x.read, DenyList, query(t, long, EntryListParams)); codeOf(err) !=
		ProblemInvalidRequest {
		t.Errorf("a long prefix: %v", err)
	}
}
