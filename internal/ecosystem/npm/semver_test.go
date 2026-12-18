// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"strings"
	"testing"
)

func TestParseVersion(t *testing.T) {
	good := []string{"0.0.0", "1.2.3", "10.20.30", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-0.3.7",
		"1.0.0-x.7.z.92", "1.0.0-x-y-z.--", "9007199254740991.0.0", "1.0.0-9007199254740990"}
	for _, v := range good {
		if _, ok := parseVersion(v); !ok {
			t.Errorf("parseVersion(%q) refused", v)
		}
	}
	bad := []string{"", "1", "1.2", "1.2.3.4", "v1.2.3", "=1.2.3", "01.2.3", "1.02.3", "1.2.03", "1.2.3-",
		"1.2.3-01", "1.2.3-a..b", "1.2.3+build", "1.2.3-a+b", "1.2.3-a_b", " 1.2.3", "1.2.3 ", "a.b.c",
		"9007199254740992.0.0", "1.0.0-9007199254740991", "99999999999999999999.0.0", "-1.0.0",
		"1.0.0-" + strings.Repeat("a", maxVersionLen)}
	for _, v := range bad {
		if _, ok := parseVersion(v); ok {
			t.Errorf("parseVersion(%q) accepted", v)
		}
	}
}

// TestCompare checks the order of https://semver.org/spec/v2.0.0.html#spec-item-11.
func TestCompare(t *testing.T) {
	order := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
		"1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "1.10.0", "2.0.0-0", "2.0.0"}
	for i := range order {
		for j := range order {
			a, _ := parseVersion(order[i])
			b, _ := parseVersion(order[j])
			want := 0
			switch {
			case i < j:
				want = -1
			case i > j:
				want = 1
			}
			if got := compare(a, b); got != want {
				t.Errorf("compare(%s, %s) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
}
