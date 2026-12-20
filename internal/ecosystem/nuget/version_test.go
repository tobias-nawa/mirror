// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"cmp"
	"slices"
	"testing"
)

// TestCompareKeys sorts keys by the precedence of NuGet: SemVer 2.0.0 precedence with a fourth release number, a
// label compared without regard to case, and label parts that int.TryParse reads compared as numbers.
func TestCompareKeys(t *testing.T) {
	want := []string{
		"1.0.0-0", "1.0.0-2", "1.0.0-10", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
		"1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.0.1", "1.0.1", "1.2.0", "1.10.0",
		"2.0.0-99999999999", "2.0.0-a", "2.0.0",
	}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortStableFunc(got, compareKeys)
	if !slices.Equal(got, want) {
		t.Errorf("sorted = %v, want %v", got, want)
	}
	for i := range want {
		for j := range want {
			if c := compareKeys(want[i], want[j]); c != cmp.Compare(i, j) {
				t.Errorf("compareKeys(%q, %q) = %d", want[i], want[j], c)
			}
		}
	}
	tests := []struct {
		a, b string
		want int
	}{
		{"1.0.0-a", "1.0.0--", 1},
		{"1.0.0.1", "1.0.0.2", -1},
		{"bad", "1.0.0", -1},
		{"1.0.0", "bad", 1},
		{"bad", "worse", 0},
	}
	for _, tt := range tests {
		if c := compareKeys(tt.a, tt.b); c != tt.want {
			t.Errorf("compareKeys(%q, %q) = %d, want %d", tt.a, tt.b, c, tt.want)
		}
	}
}

func TestParseKey(t *testing.T) {
	for _, k := range []string{"0.0.0", "1.2.3", "1.2.3.4", "1.2.3-a", "1.2.3-a.b-c.0", "1.2.3--", "1.2.3-0a",
		"1.2.3-a-1"} {
		if !validKey(k) {
			t.Errorf("validKey(%q) = false", k)
		}
	}
	for _, k := range []string{"", "1", "1.2", "1.2.3.4.5", "01.2.3", "1.2.3-", "1.2.3-A", "1.2.3-a..b", "1.2.3+b",
		"1.2.3-a_b", "1.2.x", "1.2.3-\u00e9", "1.2.3.0", "1.2.3-01", "1.2.3--1", "1.2.3-a.-0"} {
		if validKey(k) {
			t.Errorf("validKey(%q) = true", k)
		}
	}
}
