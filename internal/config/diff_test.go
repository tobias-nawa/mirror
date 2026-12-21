// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestDiff(t *testing.T) {
	// host.socket_dir must be absolute on the system that runs the test; %q writes it as a TOML basic string.
	socketDir := fmt.Sprintf("%q", filepath.Join(os.TempDir(), "m"))
	base := "[policy]\ncooldown = \"7d\"\n" + npmMirror
	for _, c := range []struct {
		name, next string
		want       []string
	}{
		{"unchanged", base, nil},
		{"a comment only", "# a note\n" + base, nil},
		{"value", "[policy]\ncooldown = \"5d\"\nreason = \"faster\"\n" + npmMirror,
			[]string{`policy.cooldown "7d" -> "5d"`, `policy.reason not set -> "faster"`}},
		{"key gone", npmMirror, []string{`policy.cooldown "7d" -> "3d"`}},
		{"mirror added", base + "[mirrors.p]\ntype = \"pypi\"\nupstream = \"https://pypi.org/simple/\"\n",
			[]string{`mirrors.p.type not set -> "pypi"`}},
		{"mirror removed", "[policy]\ncooldown = \"7d\"\n", []string{`mirrors.m.type "npm" -> not set`}},
		{"restart keys", base + "[storage]\ndir = \"/srv/s\"\n[database]\npath = \"/srv/db\"\n" +
			"key_file = \"/srv/key\"\n[tls]\nca_dir = \"/srv/ca\"\n[host]\nsocket_dir = " + socketDir + "\n" +
			"group = \"ops\"\nservice = \"mirror2\"\n",
			[]string{`storage.dir restart`, `database.path restart`, `database.key_file restart`,
				`tls.ca_dir restart`, `host.socket_dir restart`, `host.group restart`, `host.service restart`}},
		{"reload keys", base + "[database]\nignore_settings = true\n[log]\nlevel = \"debug\"\n",
			[]string{`database.ignore_settings false -> true`, `log.level "info" -> "debug"`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := Diff(mustLoad(t, base), mustLoad(t, c.next))
			for _, w := range c.want {
				if !hasChange(got, w) {
					t.Errorf("no change %q in %v", w, got)
				}
			}
			if c.want == nil && len(got) != 0 {
				t.Errorf("changes = %v", got)
			}
			for _, ch := range got {
				if ch.Restart != restartKeys[ch.Key] {
					t.Errorf("%s: restart = %t", ch.Key, ch.Restart)
				}
			}
		})
	}
}

// hasChange reports whether got has the change w: "<key> <old> -> <new>", or "<key> restart" for a key of the class
// restart with any values.
func hasChange(got []Change, w string) bool {
	for _, c := range got {
		if key, ok := strings.CutSuffix(w, " restart"); ok && c.Key == key {
			return c.Restart
		}
		if fmt.Sprintf("%s %s -> %s", c.Key, c.Old, c.New) == w {
			return !c.Restart
		}
	}
	return false
}

func TestDiffLongValue(t *testing.T) {
	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("\"@team-%03d/*\"", i)
	}
	next := mustLoad(t, "[types.npm]\nprivate_namespaces = ["+strings.Join(names, ", ")+"]\n")
	got := Diff(mustLoad(t, ""), next)
	if len(got) != 1 || got[0].Key != "types.npm.private_namespaces" || got[0].Old != "not set" ||
		!strings.HasPrefix(got[0].New, "(") || !strings.Contains(got[0].New, "bytes, sha256 ") ||
		len(got[0].New) > 64 {
		t.Errorf("changes = %v", got)
	}
}

func TestLive(t *testing.T) {
	a, b := Defaults(), Defaults()
	l := NewLive(a)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				if s := l.Load(); s != a && s != b {
					t.Error("Load returned other settings")
					return
				}
			}
		})
	}
	l.Store(b)
	wg.Wait()
	if l.Load() != b {
		t.Error("Store did not put the settings in force")
	}
}
