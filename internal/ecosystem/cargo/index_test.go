// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

const zeroSum = `"0000000000000000000000000000000000000000000000000000000000000000"`

func TestParseIndexReal(t *testing.T) {
	lines, listed, err := newAdapter(t).parseIndex([]byte(itoaIndex), "itoa")
	if err != nil || listed != 3 || len(lines) != 3 {
		t.Fatalf("parseIndex = %d lines of %d, %v", len(lines), listed, err)
	}
	want := []struct {
		vers, cksum string
		published   time.Time
		raw         string
	}{
		{"0.4.8", sum048, time.Date(2021, 8, 22, 5, 23, 32, 0, time.UTC), itoa048},
		{"1.0.0", sum100, time.Date(2021, 12, 12, 18, 42, 10, 0, time.UTC), itoa100},
		{"1.0.19", sum1019, time.Date(2026, 11, 9, 1, 42, 29, 0, time.UTC), itoa1019},
	}
	for i, w := range want {
		l := lines[i]
		if l.name != "itoa" || l.vers != w.vers || l.key != w.vers || l.cksum != w.cksum ||
			!l.published.Equal(w.published) || l.external || string(l.raw) != w.raw {
			t.Errorf("line %d = %+v", i, l)
		}
	}
}

func TestParseLineLeavesOut(t *testing.T) {
	name, vers, sum := `"foo"`, `"1.0.0"`, zeroSum
	tests := map[string]string{
		"not JSON":              `not json`,
		"an array":              `[1]`,
		"two objects":           mk("name", name, "vers", vers) + "{}",
		"name twice":            mk("name", name, "vers", vers, "name", `"bar"`),
		"vers twice":            mk("name", name, "vers", vers, "vers", `"2.0.0"`),
		"other crate":           mk("name", `"bar"`, "vers", vers, "cksum", sum),
		"other spelling":        mk("name", `"Fo_o"`, "vers", vers, "cksum", sum),
		"name in other case":    mk("Name", name, "vers", vers, "cksum", sum),
		"no name":               mk("vers", vers, "cksum", sum),
		"name not a string":     mk("name", `1`, "vers", vers),
		"no vers":               mk("name", name, "cksum", sum),
		"vers not SemVer":       mk("name", name, "vers", `"1.0"`, "cksum", sum),
		"vers with v":           mk("name", name, "vers", `"v1.0.0"`, "cksum", sum),
		"vers with space":       mk("name", name, "vers", `"1.0.0 "`, "cksum", sum),
		"schema 3":              mk("name", name, "vers", vers, "cksum", sum, "v", `3`),
		"schema null":           mk("name", name, "vers", vers, "cksum", sum, "v", `null`),
		"schema 2.0":            mk("name", name, "vers", vers, "cksum", sum, "v", `2.0`),
		"schema string":         mk("name", name, "vers", vers, "cksum", sum, "v", `"2"`),
		"invalid UTF-8":         mk("name", name, "vers", vers, "description", "\"\xff\""),
		"truncated":             `{"name":"foo","vers":"1.0.0"`,
		"name with unicode esc": mk("name", `"fo\u00f6"`, "vers", vers),
	}
	a := newAdapter(t)
	for what, line := range tests {
		if l, ok := a.parseLine([]byte(line), "foo"); ok {
			t.Errorf("%s: parseLine(%s) = %+v", what, line, l)
		}
	}
}

func TestParseLineFacts(t *testing.T) {
	name, vers := `"Foo"`, `"1.0.0+build.1"`
	dep := func(fields ...string) string { return "[" + mk(fields...) + "]" }
	tests := []struct {
		what      string
		line      string
		cksum     string
		published time.Time
		external  bool
	}{
		{"all facts", mk("name", name, "vers", vers, "cksum", `"`+sum100+`"`, "pubtime", `"2026-12-15T18:55:01Z"`,
			"v", `2`), sum100, time.Date(2026, 12, 15, 18, 55, 1, 0, time.UTC), false},
		{"schema 1", mk("name", name, "vers", vers, "v", `1`), "", time.Time{}, false},
		{"upper-case cksum", mk("name", name, "vers", vers, "cksum", `"`+strings.ToUpper(sum100)+`"`), "",
			time.Time{}, false},
		{"short cksum", mk("name", name, "vers", vers, "cksum", `"`+sum100[:63]+`"`), "", time.Time{}, false},
		{"cksum not a string", mk("name", name, "vers", vers, "cksum", `1`), "", time.Time{}, false},
		{"pubtime with fraction", mk("name", name, "vers", vers, "pubtime", `"2026-12-15T18:55:01.5Z"`), "",
			time.Time{}, false},
		{"pubtime with offset", mk("name", name, "vers", vers, "pubtime", `"2026-12-15T18:55:01+00:00"`), "",
			time.Time{}, false},
		{"pubtime not a date", mk("name", name, "vers", vers, "pubtime", `"2026-13-45T18:55:01Z"`), "",
			time.Time{}, false},
		{"pubtime null", mk("name", name, "vers", vers, "pubtime", `null`), "", time.Time{}, false},
		{"dependency of this registry", mk("name", name, "vers", vers, "deps", dep("name", `"a"`, "registry",
			`null`)), "", time.Time{}, false},
		{"dependency of another registry", mk("name", name, "vers", vers, "deps", dep("name", `"a"`, "registry",
			`"https://github.com/rust-lang/crates.io-index"`)), "", time.Time{}, true},
		{"build dependency of another registry", mk("name", name, "vers", vers, "deps", dep("kind", `"build"`,
			"registry", `"sparse+https://r.example/"`)), "", time.Time{}, true},
		{"dev dependency of another registry", mk("name", name, "vers", vers, "deps", dep("kind", `"dev"`,
			"registry", `"sparse+https://r.example/"`)), "", time.Time{}, false},
		{"registry not a string", mk("name", name, "vers", vers, "deps", dep("registry", `1`)), "", time.Time{},
			true},
		{"deps not a list", mk("name", name, "vers", vers, "deps", `{}`), "", time.Time{}, true},
		{"a dependency null", mk("name", name, "vers", vers, "deps", `[null]`), "", time.Time{}, true},
		{"deps null", mk("name", name, "vers", vers, "deps", `null`), "", time.Time{}, false},
	}
	a := newAdapter(t)
	for _, tt := range tests {
		l, ok := a.parseLine([]byte(tt.line), "foo")
		if !ok {
			t.Errorf("%s: parseLine left out %s", tt.what, tt.line)
			continue
		}
		if l.name != "Foo" || l.vers != "1.0.0+build.1" || l.key != "1.0.0" || l.cksum != tt.cksum ||
			!l.published.Equal(tt.published) || l.external != tt.external {
			t.Errorf("%s: parseLine = %+v", tt.what, l)
		}
	}
}

func TestParseIndexSkipsAndCounts(t *testing.T) {
	raw := "\n" + itoa048 + "\r\n  \n" + `not json` + "\n" + mk("name", `"evil"`, "vers", `"9.0.0"`) + "\n" +
		mk("name", `"itoa"`, "vers", `"2.0.0"`, "v", `3`) + "\n" + itoa100
	lines, listed, err := newAdapter(t).parseIndex([]byte(raw), "itoa")
	if err != nil || listed != 5 || len(lines) != 2 {
		t.Fatalf("parseIndex = %d lines of %d, %v", len(lines), listed, err)
	}
	if string(lines[0].raw) != itoa048+"\r" || string(lines[1].raw) != itoa100 {
		t.Errorf("raw lines = %q, %q", lines[0].raw, lines[1].raw)
	}
}

func TestParseIndexErrors(t *testing.T) {
	a := newAdapter(t)
	line := func(v string) string { return mk("name", `"foo"`, "vers", `"`+v+`"`) }
	tests := map[string]struct {
		raw  string
		code string
		err  error
	}{
		"one version twice":         {line("1.0.0") + "\n" + line("1.0.0"), "", errDuplicateVersion},
		"one version with build":    {line("1.0.0") + "\n" + line("1.0.0+extra"), "", errDuplicateVersion},
		"too many lines":            {strings.Repeat("x\n", maxLines+1), ecosystem.CodeSizeLimit, nil},
		"a line over the line size": {`{"a":"` + strings.Repeat("a", maxLineBytes) + `"}`, ecosystem.CodeSizeLimit, nil},
	}
	for what, tt := range tests {
		_, _, err := a.parseIndex([]byte(tt.raw), "foo")
		if tt.err != nil && !errors.Is(err, tt.err) {
			t.Errorf("%s: err = %v, want %v", what, err, tt.err)
		}
		if tt.code != "" {
			var ee *ecosystem.Error
			if !errors.As(err, &ee) || ee.Code != tt.code {
				t.Errorf("%s: err = %v, want code %s", what, err, tt.code)
			}
		}
	}
	// cargo keeps Foo and foo apart; the policy would decide them as one package.
	for _, names := range [][2]string{{"foo", "Foo"}, {"foo_bar", "Foo_bar"}} {
		raw := mk("name", `"`+names[0]+`"`, "vers", `"1.0.0"`) + "\n" + mk("name", `"`+names[1]+`"`, "vers", `"2.0.0"`)
		file := strings.ToLower(names[0])
		if _, _, err := a.parseIndex([]byte(raw), file); !errors.Is(err, errSpellings) {
			t.Errorf("%s and %s: err = %v, want %v", names[0], names[1], err, errSpellings)
		}
	}
	// A duplicate among lines that are left out does not count: cargo ignores those lines too.
	raw := line("1.0.0") + "\n" + mk("name", `"foo"`, "vers", `"1.0.0"`, "v", `3`)
	if lines, _, err := a.parseIndex([]byte(raw), "foo"); err != nil || len(lines) != 1 {
		t.Errorf("parseIndex = %d lines, %v", len(lines), err)
	}
}

func TestReadObject(t *testing.T) {
	good := []string{`{}`, ` {"a":1} `, "{\"a\":{\"a\":1,\"a\":2}}\r"}
	for _, s := range good {
		if _, err := readObject([]byte(s)); err != nil {
			t.Errorf("readObject(%q): %v", s, err)
		}
	}
	bad := []string{``, `[]`, `"a"`, `{"a":1,"a":2}`, `{"a":1} x`, `{"a":1}{}`, `{"a":}`, `{"a":1`, `{1:2}`}
	for _, s := range bad {
		if _, err := readObject([]byte(s)); err == nil {
			t.Errorf("readObject(%q) accepted it", s)
		}
	}
}
