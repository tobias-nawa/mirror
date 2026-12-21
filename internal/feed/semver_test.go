// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"strings"
	"testing"
)

func TestParseSemver(t *testing.T) {
	t.Parallel()
	valid := []string{
		"0.0.0", "1.2.3", "10.20.30", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-0.3.7", "1.0.0-x.7.z.92",
		"1.0.0-x-y-z.--", "1.0.0-alpha+001", "1.0.0+20130313144700", "1.0.0-beta+exp.sha.5114f85",
		"1.0.0+21AF26D3----117B344092BD", "1.0.0+0.build.01", "99999999999999999999999.0.0",
	}
	for _, s := range valid {
		if _, ok := parseSemver(s); !ok {
			t.Errorf("parseSemver(%q) refused", s)
		}
	}
	invalid := []string{
		"", "0", "1", "1.2", "1.2.3.4", "v1.2.3", "01.2.3", "1.02.3", "1.2.03", "1.2.3-", "1.2.3+", "1.2.3-01",
		"1.2.3-a..b", "1.2.3+a..b", "1.2.3-a_b", "1.2.3+a+b", "1.2.3 ", " 1.2.3", "1.2.-3", "1..3", "a.b.c",
		"1.2.3-\u00e4", "*", "1.2.3-alpha.01",
	}
	for _, s := range invalid {
		if _, ok := parseSemver(s); ok {
			t.Errorf("parseSemver(%q) accepted", s)
		}
	}
}

func TestCompareSemver(t *testing.T) {
	t.Parallel()
	// The order from https://semver.org/#spec-item-11, then larger numbers.
	order := []string{
		"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
		"1.0.0-rc.1", "1.0.0", "2.0.0", "2.1.0", "2.1.1", "2.1.10", "10.0.0", "18446744073709551616.0.0",
	}
	for i, a := range order {
		for j, b := range order {
			va, _ := parseSemver(a)
			vb, _ := parseSemver(b)
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := compareSemver(va, vb); got != want {
				t.Errorf("compareSemver(%s, %s) = %d, want %d", a, b, got, want)
			}
		}
	}
	a, _ := parseSemver("1.0.0+a")
	b, _ := parseSemver("1.0.0+b")
	if compareSemver(a, b) != 0 {
		t.Error("build metadata changed the precedence")
	}
	long, _ := parseSemver("1.0.0-" + strings.Repeat("1", 40))
	short, _ := parseSemver("1.0.0-9")
	if compareSemver(long, short) != 1 {
		t.Error("a long numeric identifier is not larger")
	}
}
