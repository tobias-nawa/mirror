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
	needSSHKeygen(t)
	s, key, bin := scriptForSystem(), newReleaseKey(t), fakeMirror(t)
	forShells(t, func(t *testing.T, sh shell) { goodRelease(t, sh, s, key, bin) })
}

func goodRelease(t *testing.T, sh shell, s script, key releaseKey, bin []byte) {
	for _, c := range []struct {
		name, dir string
		args      []string
	}{
		{"latest", "latest/download", nil},
		{"pinned version", "download/v1.2.3", []string{"--version", "v1.2.3"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRelease(t)
			r.publish(key, c.dir, "v1.2.3", bin)
			path := copyScript(t, s, t.TempDir(), testEdits(s, r, key))
			args := append(append(c.args, userArgs()...), "--yes")
			res := runScript(t, sh, path, args...)
			install := strings.TrimSpace("install " + strings.Join(userArgs(), " "))
			want := []string{install, install + " --apply --yes"}
			if res.code != 0 || !slices.Equal(res.calls, want) || len(res.tmp) != 0 {
				t.Fatalf("install = %d, calls %q, want %q, tmp %d:\n%s", res.code, res.calls, want, len(res.tmp),
					res.output)
			}
			if !strings.Contains(res.output, "matches the signed SHA256SUMS of v1.2.3") {
				t.Errorf("no note about the checked release:\n%s", res.output)
			}
		})
	}
}

func TestInstallWithoutTerminalStopsAfterTheDryRun(t *testing.T) {
	needSSHKeygen(t)
	s, key, r := scriptForSystem(), newReleaseKey(t), newRelease(t)
	r.publish(key, "latest/download", "v1.2.3", fakeMirror(t))
	path := copyScript(t, s, t.TempDir(), testEdits(s, r, key))
	forShells(t, func(t *testing.T, sh shell) {
		res := runScript(t, sh, path, userArgs()...)
		install := strings.TrimSpace("install " + strings.Join(userArgs(), " "))
		if res.code == 0 || !strings.Contains(res.output, "no terminal to ask") ||
			!slices.Equal(res.calls, []string{install}) || len(res.tmp) != 0 {
			t.Fatalf("install = %d, calls %q, tmp %d:\n%s", res.code, res.calls, len(res.tmp), res.output)
		}
	})
}

// failure is a release that a script must refuse before it runs anything.
type failure struct {
	name  string
	setup func(r *release, key, other releaseKey, bin []byte)
	args  []string
	arch  bool // replace the architecture with one that has no release
	want  string
}

func TestInstallRefusesBadReleases(t *testing.T) {
	needSSHKeygen(t)
	s, key, other, bin := scriptForSystem(), newReleaseKey(t), newReleaseKey(t), fakeMirror(t)
	forShells(t, func(t *testing.T, sh shell) { badReleases(t, sh, s, key, other, bin) })
}

func badReleases(t *testing.T, sh shell, s script, key, other releaseKey, bin []byte) {
	latest := func(r *release, key, _ releaseKey, bin []byte) { r.publish(key, "latest/download", "v1.2.3", bin) }
	for _, c := range []failure{
		{"signed by another key", func(r *release, _, other releaseKey, bin []byte) {
			r.publish(other, "latest/download", "v1.2.3", bin)
		}, nil, false, "does not match the release key"},
		{"SHA256SUMS changed after signing", func(r *release, key, _ releaseKey, bin []byte) {
			sums := r.publish(key, "latest/download", "v1.2.3", bin)
			r.put("/releases/latest/download/SHA256SUMS", append(sums, "0000  mirror_v9.9.9_x\n"...))
		}, nil, false, "does not match the release key"},
		{"no signature", func(r *release, key, _ releaseKey, bin []byte) {
			r.publish(key, "latest/download", "v1.2.3", bin)
			delete(r.files, "/releases/latest/download/SHA256SUMS.sig")
		}, nil, false, "cannot download"},
		{"wrong hash", func(r *release, key, _ releaseKey, bin []byte) {
			r.publish(key, "latest/download", "v1.2.3", bin)
			r.put("/releases/download/v1.2.3/"+assetName("v1.2.3"), append(append([]byte(nil), bin...), 0))
		}, nil, false, "but the signed SHA256SUMS says"},
		{"older release for a pinned version", func(r *release, key, _ releaseKey, bin []byte) {
			r.publish(key, "download/v1.2.4", "v1.2.3", bin)
		}, []string{"--version", "v1.2.4"}, false, "is for v1.2.3, not v1.2.4"},
		{"no binary for this system", func(r *release, key, _ releaseKey, _ []byte) {
			sums := []byte(strings.Repeat("1", 64) + "  mirror_v1.2.3_plan9_386\n")
			r.put("/releases/latest/download/SHA256SUMS", sums)
			r.put("/releases/latest/download/SHA256SUMS.sig", key.sign(sums))
		}, nil, false, "lists no binary for"},
		{"unknown architecture", latest, nil, true, "unsupported architecture"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRelease(t)
			c.setup(r, key, other, bin)
			edits := testEdits(s, r, key)
			if c.arch {
				edits = append(edits, edit{s.archLine, unknownArch(s)})
			}
			res := runScript(t, sh, copyScript(t, s, t.TempDir(), edits), append(c.args, "--yes")...)
			if res.code == 0 || !strings.Contains(res.output, c.want) || len(res.calls) != 0 || len(res.tmp) != 0 {
				t.Fatalf("install = %d, want the reason %q, calls %q, tmp %d:\n%s", res.code, c.want, res.calls,
					len(res.tmp), res.output)
			}
			checkNoBinaryAfterBadSums(t, r, c.name)
		})
	}
}

func unknownArch(s script) string {
	if strings.HasSuffix(s.path, ".ps1") {
		return "    $arch = 'MIPS'"
	}
	return "    arch=sparc64"
}

// TestInstallRefusesPlainHTTP keeps the HTTPS-only rule of the script while the fake release speaks plain HTTP.
func TestInstallRefusesPlainHTTP(t *testing.T) {
	needSSHKeygen(t)
	s, key, r := scriptForSystem(), newReleaseKey(t), newRelease(t)
	r.publish(key, "latest/download", "v1.2.3", fakeMirror(t))
	path := copyScript(t, s, t.TempDir(), httpsEdits(s, r, key))
	want := "cannot download"
	if strings.HasSuffix(s.path, ".ps1") {
		want = "did not end over https"
	}
	forShells(t, func(t *testing.T, sh shell) {
		res := runScript(t, sh, path, "--yes")
		if res.code == 0 || !strings.Contains(res.output, want) || len(res.calls) != 0 || len(res.tmp) != 0 {
			t.Fatalf("install = %d, want the reason %q, calls %q, tmp %d:\n%s", res.code, want, res.calls,
				len(res.tmp), res.output)
		}
		checkNoBinaryAfterBadSums(t, r, "plain HTTP")
	})
}

// checkNoBinaryAfterBadSums fails when a script fetched the binary although SHA256SUMS did not pass its checks.
func checkNoBinaryAfterBadSums(t *testing.T, r *release, name string) {
	t.Helper()
	if name == "wrong hash" {
		return
	}
	for _, p := range r.requests() {
		if strings.Contains(p, "/mirror_") {
			t.Errorf("the script fetched the binary %s before SHA256SUMS passed", p)
		}
	}
}
