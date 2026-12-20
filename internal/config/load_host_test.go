// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadHost(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "run")
	quoted := strings.ReplaceAll(abs, `\`, `\\`)
	for _, c := range []struct {
		name, in string
		want     Host
	}{
		{"defaults", "", Host{Service: "mirror"}},
		{"all keys", "[host]\nsocket_dir = \"" + quoted + "\"\ngroup = \"mirror-operators\"\nservice = \"mirror-2\"\n",
			Host{SocketDir: abs, Group: "mirror-operators", Service: "mirror-2"}},
		{"group number", "[host]\ngroup = \"1001\"\n", Host{Group: "1001", Service: "mirror"}},
		{"group SID", "[host]\ngroup = \"S-1-5-32-544\"\n", Host{Group: "S-1-5-32-544", Service: "mirror"}},
		{"group with a space", "[host]\ngroup = \"Domain Users\"\n", Host{Group: "Domain Users", Service: "mirror"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := mustLoad(t, c.in).Host; got != c.want {
				t.Errorf("Host = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestLoadHostRefuses(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"relative folder", "socket_dir = \"mirror-data/run\"", "host.socket_dir must be an absolute path"},
		{"empty folder", "socket_dir = \"\"", "host.socket_dir must be a path"},
		{"control character in the folder", "socket_dir = \"/run/\\u0007\"", "control character"},
		{"empty group", "group = \"\"", "host.group must be the name"},
		{"group with a space at the end", "group = \"ops \"", "host.group must be the name"},
		{"group with a control character", "group = \"o\\tps\"", "host.group must be the name"},
		{"long group", "group = \"" + strings.Repeat("g", maxGroupName+1) + "\"", "host.group must be the name"},
		{"empty service", "service = \"\"", "host.service must be the name"},
		{"service with a dot", "service = \"mirror.1\"", "host.service must be the name"},
		{"service with a backslash", "service = \"a\\\\b\"", "host.service must be the name"},
		{"long service", "service = \"" + strings.Repeat("s", 65) + "\"", "host.service must be the name"},
		{"unknown key", "socket = \"/run/mirror\"", "unknown key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load("m.toml", []byte("version = 1\n[host]\n"+c.in+"\n"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Load: %v, want %q", err, c.want)
			}
		})
	}
}

func TestHostFolder(t *testing.T) {
	if dir, ok := Defaults().Host.Folder(); ok || dir != filepath.FromSlash("mirror-data/run") {
		t.Errorf("default folder %q, %v", dir, ok)
	}
	abs := filepath.Join(t.TempDir(), "run")
	if dir, ok := (Host{SocketDir: abs}).Folder(); !ok || dir != abs {
		t.Errorf("configured folder %q, %v", dir, ok)
	}
}
