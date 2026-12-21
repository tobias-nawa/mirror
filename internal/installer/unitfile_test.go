// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// wantHardening is the list of decision 0078, written out here so a change of Hardening fails this test.
var wantHardening = []string{
	"User=mirror", "Group=mirror", "NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/var/lib/mirror",
	"ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "ProtectKernelTunables=yes",
	"ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectClock=yes",
	"ProtectHostname=yes", "ProtectProc=invisible", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
	"RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes",
	"MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources",
	"SystemCallArchitectures=native", "CapabilityBoundingSet=", "AmbientCapabilities=", "RemoveIPC=yes",
	"KeyringMode=private", "UMask=0077", "StateDirectory=mirror", "StateDirectoryMode=0700",
	"RuntimeDirectory=mirror", "RuntimeDirectoryMode=0750", "Type=exec", "Restart=on-failure",
	"ExecStart=/usr/local/bin/mirror serve --config /etc/mirror/mirror.toml", "WantedBy=multi-user.target",
}

var wantUserHardening = []string{
	"NoNewPrivileges=yes", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "RestrictNamespaces=yes",
	"RestrictRealtime=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes", "MemoryDenyWriteExecute=yes",
	"SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources", "SystemCallArchitectures=native",
	"UMask=0077", "RuntimeDirectory=mirror", "RuntimeDirectoryMode=0700",
	"ExecStart=/srv/alice/.local/bin/mirror serve --config /srv/alice/.config/mirror/mirror.toml",
	"WantedBy=default.target",
}

func unitLines(unit string) map[string]bool {
	lines := map[string]bool{}
	for _, l := range strings.Split(unit, "\n") {
		lines[l] = true
	}
	return lines
}

func TestSystemUnitHardening(t *testing.T) {
	lines := unitLines(systemUnit(mustLayout(LinuxSystem)))
	for _, w := range wantHardening {
		if !lines[w] {
			t.Errorf("the system unit has no line %q", w)
		}
	}
	// The data folder of the layout is the one folder the unit opens for writes.
	if l := mustLayout(LinuxSystem); !lines["ReadWritePaths="+l.Data] {
		t.Errorf("ReadWritePaths is not %s", l.Data)
	}
	for _, bad := range []string{"PrivateUsers=yes", "DynamicUser=yes", "ProcSubset=pid"} {
		if lines[bad] {
			t.Errorf("the system unit has %q", bad)
		}
	}
}

func TestUserUnitHardening(t *testing.T) {
	lines := unitLines(userUnit(mustLayout(LinuxUser)))
	for _, w := range wantUserHardening {
		if !lines[w] {
			t.Errorf("the user unit has no line %q", w)
		}
	}
	for l := range lines {
		if strings.HasPrefix(l, "User=") || strings.HasPrefix(l, "Protect") || strings.HasPrefix(l, "Private") {
			t.Errorf("the user unit has %q, which needs root or user namespaces", l)
		}
	}
}

// TestUnitsVerify runs systemd-analyze verify on both units where systemd is installed. The program in ExecStart
// must exist, so the test puts the test binary in its place.
func TestUnitsVerify(t *testing.T) {
	analyze, err := exec.LookPath("systemd-analyze")
	if err != nil || runtime.GOOS != "linux" {
		t.Skip("systemd-analyze is not installed")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, unit, binary string
		user               bool
	}{
		{"mirror.service", systemUnit(mustLayout(LinuxSystem)), "/usr/local/bin/mirror", false},
		{"mirror-user.service", userUnit(mustLayout(LinuxUser)), "/srv/alice/.local/bin/mirror", true},
	} {
		path := filepath.Join(t.TempDir(), tc.name)
		unit := strings.Replace(tc.unit, "ExecStart="+tc.binary, "ExecStart="+exe, 1)
		if err := os.WriteFile(path, []byte(unit), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"verify", "--recursive-errors=no", path}
		env := []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
		if tc.user {
			// The manager of the user lives below the runtime folder of the user.
			runtimeDir, ok := os.LookupEnv("XDG_RUNTIME_DIR")
			if !ok {
				t.Log("no XDG_RUNTIME_DIR: the user unit is not verified")
				continue
			}
			args = append([]string{"--user"}, args...)
			env = append(env, "XDG_RUNTIME_DIR="+runtimeDir)
		}
		cmd := exec.Command(analyze, args...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
			t.Errorf("%s: %v\n%s", tc.name, err, out)
		}
	}
}

func TestLaunchdPlist(t *testing.T) {
	l := mustLayout(Darwin)
	text := launchdPlist(l)
	dec := xml.NewDecoder(strings.NewReader(text))
	var values []string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if c, ok := tok.(xml.CharData); ok && strings.TrimSpace(string(c)) != "" {
			values = append(values, string(c))
		}
	}
	got := strings.Join(values, "|")
	for _, w := range []string{"Label|mirror", "ProgramArguments|/usr/local/bin/mirror|serve|--config|" +
		"/Library/Application Support/mirror/mirror.toml", "UserName|_mirror", "GroupName|_mirror", "Umask|63",
		"WorkingDirectory|/Library/Application Support/mirror/data",
		"StandardErrorPath|/Library/Logs/mirror/mirror.log"} {
		if !strings.Contains(got, w) {
			t.Errorf("no %q in %q", w, got)
		}
	}
	for _, w := range []string{"<key>InitGroups</key>\n\t<true/>", "<key>RunAtLoad</key>\n\t<true/>",
		"<key>SuccessfulExit</key>\n\t\t<false/>"} {
		if !strings.Contains(text, w) {
			t.Errorf("no %q", w)
		}
	}
	if xmlText("a<&>") != "a&lt;&amp;&gt;" {
		t.Error(xmlText("a<&>"))
	}
}
