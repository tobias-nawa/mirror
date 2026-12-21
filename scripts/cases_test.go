// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package scripts

import (
	"runtime"
	"slices"
	"strings"
	"testing"
)

// userArgs are the arguments for a service of the own account on Linux and macOS, so install.sh runs the second step
// without sudo, which would drop the variables of the fake mirror. install.ps1 takes no such argument.
func userArgs() []string {
	if runtime.GOOS != "windows" {
		return []string{"--user"}
	}
	return nil
}

func installCalls(extra ...string) []string {
	install := strings.TrimSpace("install " + strings.Join(userArgs(), " "))
	out := []string{install}
	for _, e := range extra {
		out = append(out, install+" "+e)
	}
	return out
}

func isPS(s script) bool { return strings.HasSuffix(s.path, ".ps1") }

// install is a release that a script installs.
type install struct {
	name    string
	setup   func(r *release, k keys, bin []byte)
	args    []string
	edits   func(s script, k keys) []edit
	version string // the version in the note about the checked release
}

// refusal is a release that a script refuses before it runs anything, with the reason want. binary marks a case
// whose check is on the binary, so the script may fetch it.
type refusal struct {
	name   string
	setup  func(r *release, k keys, bin []byte)
	args   []string
	edits  func(s script, k keys) []edit
	want   string
	binary bool
}

// latest publishes a good release of v1.2.3 as the newest one.
func latest(r *release, k keys, bin []byte) { r.publish(k, "latest/download", "v1.2.3", bin) }

// runInstalls runs each case in each shell with the keys k.
func runInstalls(t *testing.T, k keys, cases []install) {
	t.Helper()
	needSSHKeygen(t)
	s, bin := scriptForSystem(), fakeMirror(t)
	forShells(t, func(t *testing.T, sh shell) {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				r := newRelease(t)
				c.setup(r, k, bin)
				res := runScript(t, sh, copyScript(t, s, t.TempDir(), caseEdits(s, r, k, c.edits)),
					append(append(c.args, userArgs()...), "--yes")...)
				want := installCalls("--apply --yes")
				if res.code != 0 || !slices.Equal(res.calls, want) || len(res.tmp) != 0 {
					t.Fatalf("install = %d, calls %q, want %q, tmp %d:\n%s", res.code, res.calls, want,
						len(res.tmp), res.output)
				}
				if !strings.Contains(res.output, "matches the release manifest of "+c.version) {
					t.Errorf("no note about the checked release %s:\n%s", c.version, res.output)
				}
			})
		}
	})
}

// runRefusals runs each case in each shell with the keys k and checks that the script ran nothing and left nothing behind.
func runRefusals(t *testing.T, k keys, cases []refusal) {
	t.Helper()
	needSSHKeygen(t)
	s, bin := scriptForSystem(), fakeMirror(t)
	forShells(t, func(t *testing.T, sh shell) {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				r := newRelease(t)
				c.setup(r, k, bin)
				res := runScript(t, sh, copyScript(t, s, t.TempDir(), caseEdits(s, r, k, c.edits)),
					append(append(c.args, userArgs()...), "--yes")...)
				want := c.want
				if res.code == 0 || !strings.Contains(res.output, want) || len(res.calls) != 0 || len(res.tmp) != 0 {
					t.Fatalf("install = %d, want the reason %q, calls %q, tmp %d:\n%s", res.code, want, res.calls,
						len(res.tmp), res.output)
				}
				if !c.binary {
					checkNoBinary(t, r)
				}
			})
		}
	})
}

func caseEdits(s script, r *release, k keys, more func(s script, k keys) []edit) []edit {
	edits := testEdits(s, r, k)
	if more != nil {
		edits = append(edits, more(s, k)...)
	}
	return edits
}

// checkNoBinary fails when a script fetched the binary although the release did not pass its checks.
func checkNoBinary(t *testing.T, r *release) {
	t.Helper()
	for _, p := range r.requests() {
		if strings.Contains(p, "/mirror_") {
			t.Errorf("the script fetched the binary %s before the release passed its checks", p)
		}
	}
}

func TestShippedScriptRefusesWithoutReleaseKey(t *testing.T) {
	forShells(t, func(t *testing.T, sh shell) {
		res := runScript(t, sh, scriptForSystem().path, "--yes")
		if res.code == 0 || !strings.Contains(res.output, "holds no release key yet") || len(res.calls) != 0 ||
			len(res.tmp) != 0 {
			t.Fatalf("shipped script = %d, calls %q, tmp %d:\n%s", res.code, res.calls, len(res.tmp), res.output)
		}
	})
}

func TestInstallOfAGoodRelease(t *testing.T) {
	runInstalls(t, newKeys(t), []install{
		{name: "latest", setup: latest, version: "v1.2.3"},
		{name: "pinned version", setup: func(r *release, k keys, bin []byte) {
			r.publish(k, "download/v1.2.3", "v1.2.3", bin)
		}, args: []string{"--version", "v1.2.3"}, version: "v1.2.3"},
		{name: "pinned release candidate", setup: func(r *release, k keys, bin []byte) {
			r.publish(k, "download/v1.3.0-rc.1", "v1.3.0-rc.1", bin)
		}, args: []string{"--version", "v1.3.0-rc.1"}, version: "v1.3.0-rc.1"},
		{name: "signed by the spare key", setup: func(r *release, k keys, bin []byte) {
			m := r.publish(k, "latest/download", "v1.2.3", bin)
			r.putManifest(k.spare, "latest/download", m)
		}, version: "v1.2.3"},
	})
}

func TestInstallWithoutTerminalStopsAfterTheDryRun(t *testing.T) {
	needSSHKeygen(t)
	s, k, r := scriptForSystem(), newKeys(t), newRelease(t)
	latest(r, k, fakeMirror(t))
	path := copyScript(t, s, t.TempDir(), testEdits(s, r, k))
	forShells(t, func(t *testing.T, sh shell) {
		res := runScript(t, sh, path, userArgs()...)
		if res.code == 0 || !strings.Contains(res.output, "no terminal to ask") ||
			!slices.Equal(res.calls, installCalls()) || len(res.tmp) != 0 {
			t.Fatalf("install = %d, calls %q, tmp %d:\n%s", res.code, res.calls, len(res.tmp), res.output)
		}
	})
}

func TestInstallRefusesBadReleases(t *testing.T) {
	other := newReleaseKey(t)
	runRefusals(t, newKeys(t), []refusal{
		{name: "signed by another key", setup: func(r *release, k keys, bin []byte) {
			r.putManifest(other, "latest/download", r.publish(k, "latest/download", "v1.2.3", bin))
		}, want: "does not match the release keys"},
		{name: "signed by the timestamp key", setup: func(r *release, k keys, bin []byte) {
			r.putManifest(k.stamp, "latest/download", r.publish(k, "latest/download", "v1.2.3", bin))
		}, want: "does not match the release keys"},
		{name: "signed in the timestamp namespace", setup: func(r *release, k keys, bin []byte) {
			m := r.publish(k, "latest/download", "v1.2.3", bin)
			r.put("/releases/latest/download/release-manifest.sig", k.main.sign(stampNamespace, m))
		}, want: "the namespace is not mirror-release"},
		{name: "manifest changed after signing", setup: func(r *release, k keys, bin []byte) {
			m := r.publish(k, "latest/download", "v1.2.3", bin)
			r.put("/releases/latest/download/release-manifest", append(m, "file x 1 "+strings.Repeat("0", 64)+"\n"...))
		}, want: "does not match the release keys"},
		{name: "no signature", setup: func(r *release, k keys, bin []byte) {
			latest(r, k, bin)
			r.remove("/releases/latest/download/release-manifest.sig")
		}, want: "cannot download"},
		{name: "wrong hash", setup: func(r *release, k keys, bin []byte) {
			latest(r, k, bin)
			changed := append([]byte(nil), bin...)
			changed[len(changed)/2] ^= 1
			r.put("/releases/download/v1.2.3/"+assetName("v1.2.3"), changed)
		}, want: "but the release manifest says", binary: true},
		{name: "binary too large", setup: func(r *release, k keys, bin []byte) {
			latest(r, k, bin)
			r.put("/releases/download/v1.2.3/"+assetName("v1.2.3"), append(append([]byte(nil), bin...), 0))
		}, want: "has more than", binary: true},
		{name: "older release for a pinned version", setup: func(r *release, k keys, bin []byte) {
			r.publish(k, "download/v1.2.4", "v1.2.3", bin)
		}, args: []string{"--version", "v1.2.4"}, want: "is for v1.2.3, not v1.2.4"},
		{name: "release candidate as the newest release", setup: func(r *release, k keys, bin []byte) {
			r.publish(k, "latest/download", "v1.3.0-rc.1", bin)
		}, want: "release candidate v1.3.0-rc.1"},
		{name: "no binary for this system", setup: func(r *release, k keys, bin []byte) {
			r.publishAs(k, "latest/download", "v1.2.3", bin, "mirror_v1.2.3_plan9_386")
		}, want: "lists no binary for"},
		{name: "unknown architecture", setup: latest, edits: func(s script, _ keys) []edit {
			return []edit{{s.archLine, unknownArch(s)}}
		}, want: "unsupported architecture"},
	})
}

func unknownArch(s script) string {
	if isPS(s) {
		return "    $arch = 'MIPS'"
	}
	return "    arch=sparc64"
}

// TestInstallRefusesPlainHTTP keeps the HTTPS-only rule of the script while the fake release speaks plain HTTP.
func TestInstallRefusesPlainHTTP(t *testing.T) {
	needSSHKeygen(t)
	s, k, r := scriptForSystem(), newKeys(t), newRelease(t)
	latest(r, k, fakeMirror(t))
	path := copyScript(t, s, t.TempDir(), httpsEdits(s, r, k))
	want := "cannot download"
	if isPS(s) {
		want = "did not end over https"
	}
	forShells(t, func(t *testing.T, sh shell) {
		res := runScript(t, sh, path, "--yes")
		if res.code == 0 || !strings.Contains(res.output, want) || len(res.calls) != 0 || len(res.tmp) != 0 {
			t.Fatalf("install = %d, want the reason %q, calls %q, tmp %d:\n%s", res.code, want, res.calls,
				len(res.tmp), res.output)
		}
		checkNoBinary(t, r)
	})
}
