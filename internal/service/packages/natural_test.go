// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package packages

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/tobias-nawa/mirror/internal/store"
)

func TestNaturalKey(t *testing.T) {
	// Each list is in natural order.
	for _, list := range [][]string{
		{"1.2.0", "1.9.0", "1.10.0", "2.0.0", "10.0.0"},
		{"1.2", "1.2.0", "1.2a", "1.2b"},
		{"1.0.0-alpha", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-beta"},
		{"a", "a1", "a2", "a10", "b"},
		{"v" + strings.Repeat("9", 98), "v1" + strings.Repeat("0", 98)},
		{"v" + strings.Repeat("9", 120), "v1" + strings.Repeat("0", 120)},
	} {
		for i := 1; i < len(list); i++ {
			if naturalKey(list[i-1]) >= naturalKey(list[i]) {
				t.Errorf("%s is not before %s: %q %q", list[i-1], list[i], naturalKey(list[i-1]),
					naturalKey(list[i]))
			}
		}
	}
	// Leading zeros do not count: the id of the version breaks the tie.
	if naturalKey("01") != naturalKey("1") || naturalKey("0") != naturalKey("00") {
		t.Error("leading zeros")
	}
	vs := []version{{key: "1.10.0"}, {key: "1.9.0"}, {key: "1.2.0"}}
	sortNatural(vs)
	if vs[0].key != "1.2.0" || vs[2].key != "1.10.0" {
		t.Errorf("sortNatural: %v", vs)
	}
}

func TestDistinct(t *testing.T) {
	if len(distinct("a", "")) != 1 || len(distinct("a", "a")) != 1 || len(distinct("a", "B")) != 2 {
		t.Error("distinct")
	}
}

// TestGroup: a version that the rules cannot read is left out; the time of the whole version wins over the times
// of its files.
func TestGroup(t *testing.T) {
	key := func(v string) (string, error) {
		if v == "bad" {
			return "", errors.New("bad")
		}
		return v, nil
	}
	rows := []store.SeenVersion{{Version: "bad"}, {Version: "1", File: "a", Published: start},
		{Version: "1", Published: day(1)}, {Version: "1", File: "b", Published: start.Add(1)},
		{Version: "2", File: "a", Published: day(2)}, {Version: "2", File: "b", Published: day(3)}}
	got := group(rows, []store.VersionSight{{Version: "bad"}, {Version: "3"}}, key)
	if len(got) != 3 || !got[0].published.Equal(day(1)) || !got[1].published.Equal(day(2)) ||
		!got[2].published.IsZero() {
		t.Errorf("group = %+v", got)
	}
}

// FuzzNaturalKey: the key never panics, stays UTF-8 for UTF-8 input, and orders two numbers as numbers.
func FuzzNaturalKey(f *testing.F) {
	f.Add("1.10.0", uint32(9), uint32(10))
	f.Add("v2.0.0+incompatible", uint32(0), uint32(100))
	f.Add("\xff1", uint32(5), uint32(5))
	f.Fuzz(func(t *testing.T, v string, a, b uint32) {
		k := naturalKey(v)
		if utf8.ValidString(v) && !utf8.ValidString(k) {
			t.Fatalf("naturalKey(%q) = %q is not UTF-8", v, k)
		}
		ka, kb := naturalKey("x"+strconv.FormatUint(uint64(a), 10)), naturalKey("x"+strconv.FormatUint(uint64(b), 10))
		if (a < b) != (ka < kb) || (a == b) != (ka == kb) {
			t.Fatalf("%d and %d: %q %q", a, b, ka, kb)
		}
	})
}
