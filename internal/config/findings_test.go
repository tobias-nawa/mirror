// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"strconv"
	"testing"
)

func TestEntryFinding(t *testing.T) {
	s := mustLoad(t, "[types.npm]\nprivate_namespaces = [\"@corp/*\"]\n"+
		"[[types.npm.policy.allow]]\npackage = \"t\"\nversion = \"1.0.0\"\nreason = \"r\"\n"+
		"[[types.npm.policy.deny]]\npackage = \"g\"\nreason = \"r\"\n"+
		npmMirror+"[mirrors.m.packages.\"left-pad\".policy]\ncooldown = \"14d\"\n"+
		"[[mirrors.m.policy.deny]]\npackage = \"d\"\nreason = \"r\"\n"+exemption("exemptions", nil))
	for _, c := range []struct {
		mirror, value string
		version       bool
		want          string
	}{
		{"m", "d", false, "16:1"},
		{"m", "t", false, "4:1"},
		{"m", "1.0.0", true, "4:1"},
		{"m", "g", false, "8:1"},
		{"m", "undici", false, "19:1"},
		{"m", "8.14.1", true, "19:1"},
		{"m", "left-pad", false, "15:12"},
		{"m", "@corp/*", false, "3:22"},
		{"m", "other", false, "12:8"},
		{"m", "other", true, "12:8"},
		{"m", "", false, "12:8"},
		{"x", "d", false, "0:0"},
	} {
		f := s.EntryFinding(c.mirror, c.value, c.version, "msg")
		if got := strconv.Itoa(f.Line) + ":" + strconv.Itoa(f.Column); got != c.want || f.Msg != "msg" || f.File != "m.toml" {
			t.Errorf("EntryFinding(%q, %q, %v) = %v at %s, want %s", c.mirror, c.value, c.version, f, got, c.want)
		}
	}
}

func TestErrorListSort(t *testing.T) {
	stop := &Error{Pos: Pos{1, 1}, Msg: msgStopped + "20 errors."}
	l := ErrorList{{Pos: Pos{3, 1}, Msg: "a"}, {Pos: Pos{1, 5}, Msg: "b"}, {Msg: "file"}, {Pos: Pos{3, 1}, Msg: "c"},
		{Pos: Pos{1, 2}, Msg: "d"}, stop}
	l.Sort()
	got := ""
	for _, e := range l {
		got += e.Msg[:1]
	}
	if got != "fdbacs" {
		t.Errorf("order %q, want whole file, by line and column, stable, the stop last", got)
	}
}
