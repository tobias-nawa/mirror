// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

var checkNameTests = []struct {
	name string
	dir  bool
	want string
}{
	{"go.mod", false, ""},
	{"example.com/m@v1.0.0/a/b.go", false, ""},
	{"a/", true, ""},
	{"a/b/", true, ""},
	{"caf\u00e9.txt", false, ""},
	{"a..b", false, ""},
	{"..a/b", false, ""},
	{"a:b", false, RuleNameDrive},
	{"ab:c", false, RuleNameReservedChar},
	{"file.txt::$DATA", false, RuleNameReservedChar},
	{"a*b", false, RuleNameReservedChar},
	{"a?b", false, RuleNameReservedChar},
	{"a<b", false, RuleNameReservedChar},
	{"a>b", false, RuleNameReservedChar},
	{"a|b", false, RuleNameReservedChar},
	{`a"b`, false, RuleNameReservedChar},
	{"a\u200bb", false, RuleNameFormatChar},
	{"a\u202eb", false, RuleNameFormatChar},
	{"cafe\u0301", false, RuleNameNormalization},
	{"a\u20dd", false, RuleNameNormalization},
	{"\u1112\u1161\u11ab", false, RuleNameNormalization},
	{"\uf900", false, RuleNameNormalization},
	{"a.", false, RuleNameTrailing},
	{"a ", false, RuleNameTrailing},
	{"dir./x", false, RuleNameTrailing},
	{"dir /x", false, RuleNameTrailing},
	{"...", false, RuleNameTrailing},
	{"a./", true, RuleNameTrailing},
	{" a", false, ""},
	{".a", false, ""},
	{"CON", false, RuleNameReserved},
	{"con", false, RuleNameReserved},
	{"aux.txt", false, RuleNameReserved},
	{"NUL.tar.gz", false, RuleNameReserved},
	{"Prn", false, RuleNameReserved},
	{"a/com1.go", false, RuleNameReserved},
	{"COM0", false, RuleNameReserved},
	{"LPT9", false, RuleNameReserved},
	{"lpt0.x", false, RuleNameReserved},
	{"COM\u00b9", false, RuleNameReserved},
	{"LPT\u00b2.txt", false, RuleNameReserved},
	{"COM\u00b3", false, RuleNameReserved},
	{"CONIN$", false, RuleNameReserved},
	{"conout$.log", false, RuleNameReserved},
	{"CON .txt", false, RuleNameReserved},
	{"con/", true, RuleNameReserved},
	{"CONSOLE", false, ""},
	{"COM10", false, ""},
	{"LPT", false, ""},
	{"xcon", false, ""},
	{"con-x.txt", false, ""},
	{"", false, RuleNameEmpty},
	{"a\xff", false, RuleNameEncoding},
	{"a\x00b", false, RuleNameControl},
	{"a\nb", false, RuleNameControl},
	{"a\x7f", false, RuleNameControl},
	{"a\u0085", false, RuleNameControl},
	{`a\b`, false, RuleNameBackslash},
	{`..\..\b`, false, RuleNameBackslash},
	{"/etc/passwd", false, RuleNameAbsolute},
	{"//server/share/a", false, RuleNameAbsolute},
	{"/", true, RuleNameAbsolute},
	{"C:", false, RuleNameDrive},
	{"c:x", false, RuleNameDrive},
	{"C:/Windows/a", false, RuleNameDrive},
	{"C:/", true, RuleNameDrive},
	{"..", false, RuleNameDotDot},
	{"../a", false, RuleNameDotDot},
	{"a/../../b", false, RuleNameDotDot},
	{"a/..", false, RuleNameDotDot},
	{"../", true, RuleNameDotDot},
	{"a//../b", false, RuleNameDotDot},
	{"a//b", false, RuleNameNotClean},
	{"./a", false, RuleNameNotClean},
	{"a/./b", false, RuleNameNotClean},
	{"a/", false, RuleNameNotClean},
	{"a//", true, RuleNameNotClean},
	{".", false, RuleNameNotClean},
	{"./", true, RuleNameNotClean},
}

func TestCheckName(t *testing.T) {
	for _, tt := range checkNameTests {
		if got := checkName(tt.name, tt.dir); got != tt.want {
			t.Errorf("checkName(%q, %v) = %q, want %q", tt.name, tt.dir, got, tt.want)
		}
	}
}

func TestNameSet(t *testing.T) {
	tests := []struct {
		name   string
		first  string
		second string
		dir    bool
		dup    bool
	}{
		{"same", "a.go", "a.go", false, true},
		{"case", "README", "readme", false, true},
		{"case deep", "pkg/Foo/a.go", "pkg/foo/A.go", false, true},
		{"kelvin sign", "\u212a.go", "k.go", false, true},
		{"long s", "\u017f.go", "S.go", false, true},
		{"dir and file", "a", "a/", true, true},
		{"different", "a.go", "b.go", false, false},
		{"prefix", "a", "ab", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newNameSet(100)
			if err := s.add(tt.first, false); err != nil {
				t.Fatalf("first add of %q: %v", tt.first, err)
			}
			if got := kind(s.add(tt.second, tt.dir)) == "rule:"+RuleDuplicate; got != tt.dup {
				t.Errorf("add(%q) after %q: duplicate = %v, want %v", tt.second, tt.first, got, tt.dup)
			}
		})
	}
}

// TestNameSetLimit counts the folders that names imply against the entry limit.
func TestNameSetLimit(t *testing.T) {
	tests := []struct {
		names []string
		max   int
		want  string
	}{
		{[]string{"a/b/c"}, 3, ""},
		{[]string{"a/b/c"}, 2, "limit:" + LimitEntries},
		{[]string{"a/b/c", "a/b/d", "a/e"}, 5, ""},
		{[]string{"a/b/c", "a/b/d", "a/e"}, 4, "limit:" + LimitEntries},
		{[]string{"a/b", "a/"}, 2, ""},
		{[]string{"x", "y", "z"}, 2, "limit:" + LimitEntries},
	}
	for _, tt := range tests {
		s := newNameSet(tt.max)
		var err error
		for _, name := range tt.names {
			if err = s.add(name, strings.HasSuffix(name, "/")); err != nil {
				break
			}
		}
		if got := kind(err); got != tt.want {
			t.Errorf("add(%q) with max %d: error = %v, want %s", tt.names, tt.max, err, tt.want)
		}
	}
}

// TestCollisions walks two entries that name the same file on Linux, macOS, or Windows.
func TestCollisions(t *testing.T) {
	tests := []struct {
		first, second string
		want          string
	}{
		{"caf\u00e9", "cafe\u0301", "rule:" + RuleNameNormalization},
		{"a", "a.", "rule:" + RuleNameTrailing},
		{"a", "a ", "rule:" + RuleNameTrailing},
		{"file", "f\u0131le", "rule:" + RuleDuplicate},
		{"FILE", "f\u0131le", "rule:" + RuleDuplicate},
		{"\u212b", "\u00e5", "rule:" + RuleDuplicate},
		{"a", "a/b", "rule:" + RuleDuplicate},
		{"a/b", "a", "rule:" + RuleDuplicate},
		{"a/b/c", "A/B", "rule:" + RuleDuplicate},
		{"a/", "a/", "rule:" + RuleDuplicate},
		{"a/b", "A/", ""},
		{"a/", "a/b", ""},
		{"x/a", "y/a", ""},
	}
	for _, tt := range tests {
		t.Run(tt.first+" "+tt.second, func(t *testing.T) {
			entry := func(name string) tarEntry {
				if strings.HasSuffix(name, "/") {
					return tdir(name)
				}
				return tfile(name, "x")
			}
			data := buildTar(t, entry(tt.first), entry(tt.second))
			err := WalkTar(context.Background(), bytes.NewReader(data), testLimits(), readAll(new([]string)))
			if got := kind(err); got != tt.want {
				t.Errorf("WalkTar(%q, %q) error = %v (%s), want %s", tt.first, tt.second, err, got, tt.want)
			}
		})
	}
}
