// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"slices"
	"testing"
)

func TestMoveTags(t *testing.T) {
	tests := []struct {
		name   string
		tags   [][2]string
		listed []string
		want   [][2]string
	}{
		{"kept", [][2]string{{"latest", "1.0.0"}}, []string{"1.0.0", "0.9.0"}, [][2]string{{"latest", "1.0.0"}}},
		{"latest moves down", [][2]string{{"latest", "2.0.0"}}, []string{"1.0.0", "1.9.0", "1.9.1-rc.1"},
			[][2]string{{"latest", "1.9.0"}}},
		{"latest does not move up", [][2]string{{"latest", "2.0.0"}}, []string{"1.0.0", "3.0.0"},
			[][2]string{{"latest", "1.0.0"}}},
		{"backport is not latest", [][2]string{{"latest", "4.2.0"}}, []string{"4.1.0", "3.4.5"},
			[][2]string{{"latest", "4.1.0"}}},
		{"pre-release tag moves to pre-release", [][2]string{{"next", "3.0.0-rc.2"}},
			[]string{"3.0.0-rc.1", "2.0.0"}, [][2]string{{"next", "3.0.0-rc.1"}, {"latest", "2.0.0"}}},
		{"tag removed", [][2]string{{"latest", "1.0.0"}, {"old", "0.1.0"}}, []string{"1.0.0"},
			[][2]string{{"latest", "1.0.0"}}},
		{"latest from highest release", [][2]string{{"latest", "0.1.0"}}, []string{"2.0.0", "1.0.0", "3.0.0-rc.1"},
			[][2]string{{"latest", "2.0.0"}}},
		{"no release", [][2]string{{"latest", "1.0.0"}}, []string{"2.0.0-rc.1"}, nil},
		{"no tags", nil, []string{"1.0.0", "1.1.0"}, [][2]string{{"latest", "1.1.0"}}},
		{"tag not a version", [][2]string{{"latest", "x"}, {"beta", ""}}, []string{"1.0.0"},
			[][2]string{{"latest", "1.0.0"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			listed := map[string]semver{}
			for _, v := range tt.listed {
				sv, ok := parseVersion(v)
				if !ok {
					t.Fatal(v)
				}
				listed[v] = sv
			}
			var tags []member
			for _, tg := range tt.tags {
				tags = append(tags, member{tg[0], quote(tg[1])})
			}
			var got [][2]string
			for _, m := range moveTags(tags, listed) {
				v, _ := str(m.value)
				got = append(got, [2]string{m.key, v})
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("moveTags = %v, want %v", got, tt.want)
			}
		})
	}
}
