// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import "testing"

func TestCheckName(t *testing.T) {
	tests := []struct {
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
		{"ab:c", false, ""},
		{"a:b", false, RuleNameDrive},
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
	for _, tt := range tests {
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
			s := nameSet{}
			if !s.add(tt.first, false) {
				t.Fatalf("first add of %q reported a duplicate", tt.first)
			}
			if got := !s.add(tt.second, tt.dir); got != tt.dup {
				t.Errorf("add(%q) after %q: duplicate = %v, want %v", tt.second, tt.first, got, tt.dup)
			}
		})
	}
}
