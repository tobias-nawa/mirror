// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"errors"
	"strings"
	"testing"
)

// The lists and pairs below are the test data of ComparableVersionTest in Maven 3.9
// (maven-artifact/src/test/java/org/apache/maven/artifact/versioning/ComparableVersionTest.java), so the port
// orders versions as Maven does.
var (
	mavenQualifierOrder = []string{"1-alpha2snapshot", "1-alpha2", "1-alpha-123", "1-beta-2", "1-beta123", "1-m2",
		"1-m11", "1-rc", "1-cr2", "1-rc123", "1-SNAPSHOT", "1", "1-sp", "1-sp2", "1-sp123", "1-abc", "1-def",
		"1-pom-1", "1-1-snapshot", "1-1", "1-2", "1-123"}
	mavenNumberOrder = []string{"2.0", "2.0.a", "2-1", "2.0.2", "2.0.123", "2.1.0", "2.1-a", "2.1b", "2.1-c",
		"2.1-1", "2.1.0.1", "2.2", "2.123", "11.a2", "11.a11", "11.b2", "11.b11", "11.m2", "11.m11", "11", "11.a",
		"11b", "11c", "11m"}
)

func TestMavenOrderOfLists(t *testing.T) {
	for _, list := range [][]string{mavenQualifierOrder, mavenNumberOrder} {
		for i := range list {
			for j := i + 1; j < len(list); j++ {
				if MavenCompare(list[i], list[j]) >= 0 || MavenCompare(list[j], list[i]) <= 0 {
					t.Errorf("want %s < %s", list[i], list[j])
				}
			}
		}
	}
}

func TestMavenEqualVersions(t *testing.T) {
	pairs := [][2]string{
		{"1", "1"}, {"1", "1.0"}, {"1", "1.0.0"}, {"1.0", "1.0.0"}, {"1", "1-0"}, {"1", "1.0-0"}, {"1.0", "1.0-0"},
		{"1a", "1-a"}, {"1a", "1.0-a"}, {"1a", "1.0.0-a"}, {"1.0a", "1-a"}, {"1.0.0a", "1-a"}, {"1x", "1-x"},
		{"1x", "1.0-x"}, {"1x", "1.0.0-x"}, {"1.0x", "1-x"}, {"1.0.0x", "1-x"}, {"1ga", "1"}, {"1release", "1"},
		{"1final", "1"}, {"1cr", "1rc"}, {"1a1", "1-alpha-1"}, {"1b2", "1-beta-2"}, {"1m3", "1-milestone-3"},
		{"1X", "1x"}, {"1A", "1a"}, {"1B", "1b"}, {"1M", "1m"}, {"1Ga", "1"}, {"1GA", "1"}, {"1RELEASE", "1"},
		{"1RELeaSE", "1"}, {"1Final", "1"}, {"1FINAL", "1"}, {"1Cr", "1Rc"}, {"1cR", "1rC"}, {"1m3", "1Milestone3"},
		{"1m3", "1MILESTONE3"}, {"1-abcdefghijklmnopqrstuvwxyz", "1-ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{"0000000000000000001", "1"}, {"000000000001", "01"}, {"0000000000000000000", "0"}, {"00000000", "0"},
	}
	for _, x := range []string{"abc", "alpha", "a", "beta", "b", "def", "milestone", "m", "RC"} {
		pairs = append(pairs, [2]string{"2-" + x, "2.0." + x}, [2]string{"2-" + x, "2.0.0." + x})
	}
	for _, p := range pairs {
		if MavenCompare(p[0], p[1]) != 0 || MavenCompare(p[1], p[0]) != 0 {
			t.Errorf("want %s == %s", p[0], p[1])
		}
		k0, err0 := MavenKey(p[0])
		k1, err1 := MavenKey(p[1])
		if err0 != nil || err1 != nil || k0 != k1 {
			t.Errorf("keys of %s and %s: %q (%v), %q (%v)", p[0], p[1], k0, err0, k1, err1)
		}
	}
}

func TestMavenOrderOfPairs(t *testing.T) {
	pairs := [][2]string{
		{"1", "2"}, {"1.5", "2"}, {"1", "2.5"}, {"1.0", "1.1"}, {"1.1", "1.2"}, {"1.0.0", "1.1"}, {"1.0.1", "1.1"},
		{"1.1", "1.2.0"}, {"1.0-alpha-1", "1.0"}, {"1.0-alpha-1", "1.0-alpha-2"}, {"1.0-alpha-1", "1.0-beta-1"},
		{"1.0-beta-1", "1.0-SNAPSHOT"}, {"1.0-SNAPSHOT", "1.0"}, {"1.0-alpha-1-SNAPSHOT", "1.0-alpha-1"},
		{"1.0", "1.0-1"}, {"1.0-1", "1.0-2"}, {"1.0.0", "1.0-1"}, {"2.0-1", "2.0.1"}, {"2.0.1-klm", "2.0.1-lmn"},
		{"2.0.1", "2.0.1-xyz"}, {"2.0.1", "2.0.1-123"}, {"2.0.1-xyz", "2.0.1-123"},
		// MNG-5568, MNG-6572, and MNG-6964.
		{"6.1.0rc3", "6.1.0"}, {"6.1.0rc3", "6.1H.5-beta"}, {"6.1.0", "6.1H.5-beta"},
		{"20190126.230843", "1234567890.12345"}, {"1234567890.12345", "123456789012345.1H.5-beta"},
		{"123456789012345.1H.5-beta", "12345678901234567890.1H.5-beta"}, {"20190126.230843", "12345678901234567890"},
		{"1-0.alpha", "1"}, {"1-0.beta", "1"}, {"1-0.alpha", "1-0.beta"},
		// Examples of the version order specification.
		{"1", "1.1"}, {"1-snapshot", "1"}, {"1", "1-sp"}, {"1-foo2", "1-foo10"}, {"1.foo", "1-1"}, {"1-1", "1.1"},
		{"1-ga", "1-sp"}, {"1-ga.1", "1-sp.1"}, {"1-sp-1", "1-ga-1"}, {"1.K", "1.7"}, {"5.aardvark", "5.zebra"},
		// Numbers of different length classes order by class first, as ComparableVersion does.
		{"1.999999999.1", "1.0000000000.1"}, {"1.999999999999999999.1", "1.0000000000000000000.1"},
	}
	for _, x := range []string{"abc", "alpha", "a", "beta", "b", "def", "milestone", "m", "RC"} {
		pairs = append(pairs, [2]string{"1.0.0." + x + "1", "1.0.0-" + x + "2"})
	}
	for _, p := range pairs {
		if MavenCompare(p[0], p[1]) != -1 || MavenCompare(p[1], p[0]) != 1 {
			t.Errorf("want %s < %s", p[0], p[1])
		}
	}
}

// TestMavenKey checks the canonical forms that the version order specification and ComparableVersion print.
func TestMavenKey(t *testing.T) {
	tests := []struct{ in, want string }{
		{"1-1.foo-bar1baz-.1", "1-1.foo-bar-1-baz-0.1"},
		{"1.0.0", "1"}, {"1.ga", "1"}, {"1.final", "1"}, {"1.0", "1"}, {"1.", "1"}, {"1-", "1"},
		{"1.0.0-foo.0.0", "1-foo"}, {"1.0.0-0.0.0", "1"},
		{"33.4.0-jre", "33.4-jre"}, {"1.0-RC1", "1-rc-1"}, {"2.0.0.Final", "2"},
		{"1.0-1", "1-1"}, {"0", "0"}, {"0.0.ga", "0"}, {"final", "0"}, {"0.1", "0.1"}, {"010.02", "10.2"}, {"1.0+build", "1-+build"},
		// Maven 3.9 reads "_" as part of a qualifier; the specification describes the separator of Maven 4.
		{"1_", "1-_"}, {"1_0", "1-_"},
	}
	for _, tt := range tests {
		got, err := MavenKey(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("MavenKey(%q) = %q, %v, want %q", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", " 1.0", "1.0 ", "1/0", "1:0", "1\\0", "1.0%", "\u0661.0", "1.0-SNAPSHOT",
		"1.0-snapshot", "1.0SNAPSHOT", "1.0-20240101.123456-1", strings.Repeat("1", maxMavenLen+1)} {
		if got, err := MavenKey(bad); !errors.Is(err, ErrMaven) {
			t.Errorf("MavenKey(%q) = %q, %v, want %v", bad, got, err, ErrMaven)
		}
	}
}

// TestMavenKeyIsWiderThanEqual shows that one deny key covers versions Maven orders apart, so the key is safe for
// deny entries only.
func TestMavenKeyIsWiderThanEqual(t *testing.T) {
	for _, tt := range []struct{ a, b string }{{"2-2", "2ga2"}, {"2-2", "2final2"}, {"1", "final1"}} {
		ka, _ := MavenKey(tt.a)
		kb, _ := MavenKey(tt.b)
		if ka != kb || MavenCompare(tt.a, tt.b) == 0 {
			t.Errorf("%q and %q: keys %q and %q, compare %d", tt.a, tt.b, ka, kb, MavenCompare(tt.a, tt.b))
		}
	}
}

// TestMavenExact keeps every spelling apart: a repository path holds the version as written.
func TestMavenExact(t *testing.T) {
	for _, v := range []string{"1.0", "1.0.0", "1-ga", "1.0.0.RELEASE", "1.0-RC1", "1.0-rc1", "2ga2", "final1", "0"} {
		if got, err := MavenExact(v); err != nil || got != v {
			t.Errorf("MavenExact(%q) = %q, %v, want %q", v, got, err, v)
		}
	}
	for _, bad := range []string{"", "1/0", "1.0-SNAPSHOT", "1.0-20240101.123456-1", strings.Repeat("1", maxMavenLen+1)} {
		if got, err := MavenExact(bad); !errors.Is(err, ErrMaven) {
			t.Errorf("MavenExact(%q) = %q, %v, want %v", bad, got, err, ErrMaven)
		}
	}
}

// FuzzMavenKey checks that a key is not empty and in lower case, that MavenExact takes what MavenKey takes and
// keeps it as written, that the order is antisymmetric, and that two
// versions that compare equal have one key, so a deny entry meets every spelling Maven calls equal. A key is not
// always its own key: ComparableVersion reads ".a." as "0.a" and "0.a" as "a", two versions that differ.
func FuzzMavenKey(f *testing.F) {
	for _, s := range []string{"1.0", "1-alpha2snapshot", "2.0.0.Final", "1a1", "1-1.foo-bar1baz-.1", "1.0+b_1", ".A."} {
		f.Add(s, "1")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		if c := MavenCompare(a, b); c != -MavenCompare(b, a) {
			t.Fatalf("MavenCompare(%q, %q) = %d is not antisymmetric", a, b, c)
		}
		ka, err := MavenKey(a)
		if err != nil {
			return
		}
		if ka == "" || strings.ToLower(ka) != ka {
			t.Fatalf("MavenKey(%q) = %q", a, ka)
		}
		if ea, err := MavenExact(a); err != nil || ea != a {
			t.Fatalf("MavenExact(%q) = %q, %v", a, ea, err)
		}
		kb, err := MavenKey(b)
		if err == nil && MavenCompare(a, b) == 0 && ka != kb {
			t.Fatalf("%q and %q compare equal and have the keys %q and %q", a, b, ka, kb)
		}
	})
}
