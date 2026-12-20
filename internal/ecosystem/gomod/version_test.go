// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import "testing"

func TestParseVersion(t *testing.T) {
	tests := []struct {
		v  string
		ok bool
	}{
		{"v0.0.0", true},
		{"v1.12.134", true},
		{"v8.0.5-pre", true},
		{"v1.0.0-RC1", true},
		{"v1.0.0-alpha.1.x-y", true},
		{"v2.0.0+incompatible", true},
		{"v0.0.0-20191109021931-daa7c04131f5", true},
		{"v1.2.4-0.20191109021931-daa7c04131f5", true},
		{"v12345678901234567890.0.0", true},
		{"", false},
		{"v", false},
		{"1.0.0", false},
		{"V1.0.0", false},
		{"v1", false},
		{"v1.2", false},
		{"v1.2.3.4", false},
		{"v01.2.3", false},
		{"v1.-2.3", false},
		{"v1.2.3-", false},
		{"v1.2.3-a..b", false},
		{"v1.2.3-01", false},
		{"v1.2.3-a_b", false},
		{"v2.0.9+meta", false},
		{"v1.0.0+incompatible", false},
		{"v0.1.0+incompatible", false},
		{"v2.0.0+incompatible+incompatible", false},
		{"v1.0.0 ", false},
	}
	for _, tt := range tests {
		if _, ok := parseVersion(tt.v); ok != tt.ok {
			t.Errorf("parseVersion(%q) ok = %v, want %v", tt.v, ok, tt.ok)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	// Each version is lower than the next, by Semantic Versioning 2.0.0, section 11.
	order := []string{
		"v0.0.0-20191109021931-daa7c04131f5",
		"v1.0.0-0.3.7",
		"v1.0.0-alpha",
		"v1.0.0-alpha.1",
		"v1.0.0-alpha.beta",
		"v1.0.0-beta",
		"v1.0.0-beta.2",
		"v1.0.0-beta.11",
		"v1.0.0-rc.1",
		"v1.0.0",
		"v1.2.4-0.20191109021931-daa7c04131f5",
		"v1.2.4",
		"v1.10.0",
		"v2.0.0+incompatible",
		"v10.0.0",
	}
	for i := range order {
		for j := range order {
			a, _ := parseVersion(order[i])
			b, _ := parseVersion(order[j])
			want := compareInts(i, j)
			if got := compareVersions(a, b); got != want {
				t.Errorf("compareVersions(%s, %s) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
}

func TestIsPseudo(t *testing.T) {
	tests := []struct {
		v    string
		want bool
	}{
		{"v0.0.0-20191109021931-daa7c04131f5", true},
		{"v1.2.4-0.20191109021931-daa7c04131f5", true},
		{"v1.2.3-pre.0.20191109021931-daa7c04131f5", true},
		{"v2.0.0-20200722182040-012345abcdef+incompatible", true},
		{"v1.2.3", false},
		{"v1.2.3-pre", false},
		{"v1.2.4-0.2019110902193-daa7c04131f5", false},
	}
	for _, tt := range tests {
		if got := isPseudo(tt.v); got != tt.want {
			t.Errorf("isPseudo(%q) = %v, want %v", tt.v, got, tt.want)
		}
	}
}
