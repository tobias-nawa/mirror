// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const profile = `mode: set
example.org/m/a/a.go:10.2,12.3 4 1
example.org/m/a/a.go:20.2,25.3 6 0
example.org/m/a/a.go:20.2,25.3 6 1
example.org/m/b/b.go:5.1,9.2 10 0
`

func TestParseProfile(t *testing.T) {
	got, err := parseProfile(profile, "example.org/m")
	want := []coverBlock{{"a/a.go", 10, 12, 4, true}, {"a/a.go", 20, 25, 6, true}, {"b/b.go", 5, 9, 10, false}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("parseProfile = %v, %v; want %v", got, err, want)
	}
	for _, bad := range []string{"no colon here", "a.go:1.2,x 1 1"} {
		if _, err := parseProfile(bad, ""); err == nil {
			t.Errorf("parseProfile(%q): want an error", bad)
		}
	}
}

func TestChangedLines(t *testing.T) {
	diff := "diff --git a/a/a.go b/a/a.go\n--- a/a/a.go\n+++ b/a/a.go\n@@ -3 +3,2 @@ func f() {\n+x\n+y\n@@ -9,2 +10,0 @@\n-gone\n" +
		"@@ -30,0 +28 @@\n+z\ndiff --git a/n.go b/n.go\n--- /dev/null\n+++ b/n.go\n@@ -0,0 +1,3 @@\n+a\n"
	want := map[string][]lineRange{"a/a.go": {{3, 4}, {28, 28}}, "n.go": {{1, 3}}}
	if got := changedLines(diff); !reflect.DeepEqual(got, want) {
		t.Errorf("changedLines = %v, want %v", got, want)
	}
}

func TestReadFloor(t *testing.T) {
	if got, err := readFloor("# total statement coverage\n\n87.5\n"); err != nil || got != 87.5 {
		t.Errorf("readFloor = %v, %v", got, err)
	}
	for _, bad := range []string{"", "# only a comment\n", "high\n"} {
		if _, err := readFloor(bad); err == nil {
			t.Errorf("readFloor(%q): want an error", bad)
		}
	}
}

func TestCoverageProblems(t *testing.T) {
	blocks, _ := parseProfile(profile, "example.org/m") // 10 of 20 statements are covered
	tests := []struct {
		name       string
		in         coverageInput
		want, says string
	}{
		{"at the floor", coverageInput{blocks: blocks, floor: 50}, "", "total 50.0% of 20 statements (floor 50.0%)"},
		{"below the floor", coverageInput{blocks: blocks, floor: 50.5}, "below the floor 50.5%", ""},
		{"far above the floor", coverageInput{blocks: blocks, floor: 40}, "", "raise the floor in " + floorFile + " to 50.0"},
		{"floor lowered", coverageInput{blocks: blocks, floor: 40, baseFloor: 45, hasBase: true}, "the floor went down from 45.0 to 40.0", ""},
		{"changed lines covered", coverageInput{blocks: blocks, floor: 50, hasBase: true,
			changed: map[string][]lineRange{"a/a.go": {{11, 11}}}}, "", "changed lines 100.0% of 4 statements"},
		{"changed lines not covered", coverageInput{blocks: blocks, floor: 50, hasBase: true,
			changed: map[string][]lineRange{"b/b.go": {{9, 30}}, "a/a.go": {{1, 10}}}}, "changed lines are covered to 28.6%", ""},
		{"no statements changed", coverageInput{blocks: blocks, floor: 50, hasBase: true,
			changed: map[string][]lineRange{"a/a.go": {{13, 19}}}}, "", "changed lines 100.0% of 0 statements"},
		{"no blocks at all", coverageInput{floor: 50}, "", "total 100.0% of 0 statements"},
	}
	for _, tt := range tests {
		var out bytes.Buffer
		problemsContain(t, tt.name, coverageProblems(tt.in, &out), tt.want)
		if !strings.Contains(out.String(), tt.says) {
			t.Errorf("%s: printed %q, want it to contain %q", tt.name, out.String(), tt.says)
		}
	}
}

func TestCoverageCommand(t *testing.T) {
	r := tempRepo(t, map[string]string{"go.mod": "module example.org/m\n\ngo 1.27.5\n", floorFile: "# floor\n50\n", "cover.out": profile})
	path := filepath.Join(r.root, "cover.out")
	tests := []struct {
		args []string
		want int
	}{
		{[]string{path}, exitOK},
		{nil, exitUsage},
		{[]string{path, "base", "extra"}, exitUsage},
		{[]string{filepath.Join(r.root, "missing.out")}, exitFail},
	}
	for _, tt := range tests {
		var stdout, stderr bytes.Buffer
		if got := coverageCommand(r, tt.args, &stdout, &stderr); got != tt.want {
			t.Errorf("coverageCommand(%q) = %d, want %d: %s", tt.args, got, tt.want, stderr.String())
		}
	}
	if err := os.WriteFile(filepath.Join(r.root, filepath.FromSlash(floorFile)), []byte("60\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if got := coverageCommand(r, []string{path}, &stdout, &stderr); got != exitFail || !strings.Contains(stderr.String(), "below the floor") {
		t.Errorf("with a higher floor: got %d, %q", got, stderr.String())
	}
}
