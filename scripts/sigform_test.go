// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package scripts

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// withManifestSig publishes v1.2.3 as the newest release and replaces the signature of its manifest with the one
// that sig makes.
func withManifestSig(sig func(k keys, m []byte) []byte) func(r *release, k keys, bin []byte) {
	return func(r *release, k keys, bin []byte) {
		m := r.publish(k, "latest/download", "v1.2.3", bin)
		r.put("/releases/latest/download/release-manifest.sig", sig(k, m))
	}
}

// armor signs the manifest with the main key and lets change edit the armored text.
func armor(change func(string) string) func(k keys, m []byte) []byte {
	return func(k keys, m []byte) []byte { return []byte(change(string(k.main.sign(namespace, m)))) }
}

// rewrap puts the base64 of an armored signature into lines of n characters.
func rewrap(n int) func(string) string {
	return func(s string) string {
		rows := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
		body := strings.Join(rows[1:len(rows)-1], "")
		out := rows[0] + "\n"
		for len(body) > n {
			out += body[:n] + "\n"
			body = body[n:]
		}
		return out + body + "\n" + rows[len(rows)-1] + "\n"
	}
}

// TestInstallRefusesSignaturesOutsideTheForm signs the manifest in ways that ssh-keygen accepts and the form of
// docs/concepts/15-updates.md does not.
func TestInstallRefusesSignaturesOutsideTheForm(t *testing.T) {
	const form = "the signature of the release manifest breaks its form"
	signWith := func(o sigOpts) func(k keys, m []byte) []byte {
		return func(k keys, m []byte) []byte { return k.main.signWith(namespace, m, o) }
	}
	runRefusals(t, newKeys(t), []refusal{
		{name: "hash sha256", setup: withManifestSig(signWith(sigOpts{hash: "sha256"})),
			want: "the hash is not sha512"},
		{name: "bytes in the reserved field", setup: withManifestSig(signWith(sigOpts{reserved: []byte("x")})),
			want: "the reserved field is not empty"},
		{name: "a NUL after the namespace", setup: withManifestSig(func(k keys, m []byte) []byte {
			return k.main.sign(namespace+"\x00", m)
		}), want: "the namespace is not mirror-release"},
		{name: "spaces in the base64", setup: withManifestSig(signWith(sigOpts{spaces: 4, spacesAt: 20})), want: form},
		{name: "CR LF line ends", setup: withManifestSig(armor(func(s string) string {
			return strings.ReplaceAll(s, "\n", "\r\n")
		})), want: form},
		{name: "a line of 80", setup: withManifestSig(armor(rewrap(80))), want: form},
		{name: "a line after the end line", setup: withManifestSig(armor(func(s string) string {
			return s + "AAAA\n"
		})), want: form},
		{name: "an empty line", setup: withManifestSig(armor(func(s string) string {
			return strings.Replace(s, "-----\n", "-----\n\n", 1)
		})), want: form},
		{name: "no begin line", setup: withManifestSig(armor(func(s string) string {
			return s[strings.Index(s, "\n")+1:]
		})), want: form},
	})
}

// TestInstallTakesALineOf76 checks the longest base64 line of the armor.
func TestInstallTakesALineOf76(t *testing.T) {
	runInstalls(t, newKeys(t), []install{{name: "a line of 76", version: "v1.2.3",
		setup: withManifestSig(armor(rewrap(76)))}})
}

// TestForgedPresenceFlag is a signature from a security key without the flag "user present" that ssh-keygen 10.2p1
// accepts: 30 bytes in the reserved field, which the signed data leaves out, hold what looks like the start of a
// signature field, and 16 spaces in the base64, which ssh-keygen skips, move a reader that takes a space for a
// character into those bytes, where it would read a flag that is set.
func TestForgedPresenceFlag(t *testing.T) {
	k := newKeys(t)
	k.main, k.spare = newSKKey(t), newSKKey(t)
	k.main.flags = 0
	reserved := make([]byte, 30)
	binary.BigEndian.PutUint32(reserved[22:], 121)
	forged := sigOpts{reserved: reserved, spaces: 16, spacesAt: 111 / 3 * 4}
	runRefusals(t, k, []refusal{{name: "forged", want: "the signature of the release manifest breaks its form",
		setup: withManifestSig(func(k keys, m []byte) []byte { return k.main.signWith(namespace, m, forged) })}})
}

// TestTimestampSignatureOutsideTheForm puts the same check on the signature of the release timestamp.
func TestTimestampSignatureOutsideTheForm(t *testing.T) {
	runRefusals(t, newKeys(t), []refusal{{name: "reserved field", setup: withStamp(func(r *release, k keys, m []byte) {
		r.put("/releases/latest/download/release-timestamp.sig",
			k.stamp.signWith(stampNamespace, freshStamp(m), sigOpts{reserved: []byte("x")}))
	}), want: "the signature of the release timestamp breaks its form: the reserved field is not empty"}})
}

// TestDownloadsStopAtTheirLimit serves files without a size and without an end. The scripts stop one byte past the
// limit, also with a curl before 8.4.0, whose --max-filesize does nothing without a size.
func TestDownloadsStopAtTheirLimit(t *testing.T) {
	needSSHKeygen(t)
	s, k, bin := scriptForSystem(), newKeys(t), fakeMirror(t)
	cases := []struct{ name, path, want string }{
		{"manifest", "/releases/latest/download/release-manifest", "has more than 65536 bytes"},
		{"binary", "/releases/download/v1.2.3/" + assetName("v1.2.3"), fmt.Sprintf("has more than %d bytes", len(bin))},
	}
	forShells(t, func(t *testing.T, sh shell) {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				r := newRelease(t)
				r.publish(k, "latest/download", "v1.2.3", bin)
				r.endless[c.path] = true
				res := start(t, sh, invocation{path: copyScript(t, s, t.TempDir(), testEdits(s, r, k)),
					args: append(userArgs(), "--yes"), env: oldCurl(t)})
				if res.code == 0 || !strings.Contains(res.output, c.want) || len(res.calls) != 0 {
					t.Fatalf("install = %d, want the reason %q, calls %q:\n%s", res.code, c.want, res.calls, res.output)
				}
				if sent := r.bytesSent(); sent > endlessCap/4 {
					t.Errorf("the server sent %d bytes before the script stopped", sent)
				}
			})
		}
	})
}

// TestRedirectToAnotherHost sends the manifest through a redirect to a host other than the release host.
func TestRedirectToAnotherHost(t *testing.T) {
	runRefusals(t, newKeys(t), []refusal{{name: "localhost", setup: func(r *release, k keys, bin []byte) {
		m := r.publish(k, "latest/download", "v1.2.3", bin)
		r.put("/elsewhere/release-manifest", m)
		port := r.srv.URL[strings.LastIndex(r.srv.URL, ":"):]
		r.redirect["/releases/latest/download/release-manifest"] = "http://localhost" + port + "/elsewhere/release-manifest"
	}, want: "not on the release host"}})
}
