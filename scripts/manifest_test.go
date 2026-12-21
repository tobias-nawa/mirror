// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package scripts

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// withManifest publishes v1.2.3 as the newest release with the manifest that change makes from a good one, signed
// by the main key, and a timestamp for it.
func withManifest(change func(m string) string) func(r *release, k keys, bin []byte) {
	return func(r *release, k keys, bin []byte) {
		r.publish(k, "latest/download", "v1.2.3", bin)
		m := []byte(change(string(manifestText("v1.2.3", bin, []string{assetName("v1.2.3")}))))
		r.putManifest(k.main, "latest/download", m)
		r.putStamp(k.stamp, "latest/download", freshStamp(m))
	}
}

func replace(old, new string) func(string) string {
	return func(m string) string { return strings.Replace(m, old, new, 1) }
}

// fileLines are n more file lines of other names.
func fileLines(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "file extra-%d 1 %s\n", i, strings.Repeat("a", 64))
	}
	return b.String()
}

// keyID is a key id of no key of the scripts.
var keyID = otherID("A")

// otherID is a key id of no key of the scripts made of the letter c. Its last character is A, because the 43
// characters of a key id hold 258 bits for the 256 of the hash, and the last 2 must be 0.
func otherID(c string) string { return "SHA256:" + strings.Repeat(c, 42) + "A" }

// TestInstallRefusesManifestsThatBreakTheFormat walks the parse rules of the manifest (docs/concepts/15-updates.md,
// The release manifest): each case is signed by the main key, so only the parse can refuse it.
func TestInstallRefusesManifestsThatBreakTheFormat(t *testing.T) {
	const format = "breaks its format"
	cases := []struct{ name, old, new string }{
		{"format version 2", "mirror-release-manifest 1", "mirror-release-manifest 2"},
		{"unknown line", "schema 23\n", "schema 23\ncomment x\n"},
		{"missing line", "schema 23\n", ""},
		{"lines out of order", "version v1.2.3\nchannel stable\n", "channel stable\nversion v1.2.3\n"},
		{"two spaces", "sequence 17", "sequence  17"},
		{"space at the end", "schema 23\n", "schema 23 \n"},
		{"carriage return", "schema 23\n", "schema 23\r\n"},
		{"tab", "schema 23", "schema\t23"},
		{"byte that is not ASCII", "schema 23", "schema 23\u00e9"},
		{"empty line", "schema 23\n", "schema 23\n\n"},
		{"channel of a candidate", "channel stable", "channel candidate"},
		{"sequence 0", "sequence 17", "sequence 0"},
		{"sequence above 2^63-1", "sequence 17", "sequence 9223372036854775808"},
		{"leading zero", "sequence 17", "sequence 017"},
		{"day that does not exist", "published 2026-12-14T09:00:00Z", "published 2026-02-30T09:00:00Z"},
		{"hour 24", "published 2026-12-14T09:00:00Z", "published 2026-12-14T24:00:00Z"},
		{"schema above 2^31-1", "schema 23", "schema 2147483648"},
		{"malformed revoke", "schema 23\n", "schema 23\nrevoke SHA256:abc\n"},
		{"three revoke lines", "schema 23\n", "schema 23\nrevoke " + keyID + "\nrevoke " + otherID("B") + "\nrevoke " +
			otherID("C") + "\n"},
		{"key id with bits after the hash", "schema 23\n", "schema 23\nrevoke SHA256:" + strings.Repeat("A", 42) + "B\n"},
		{"file size 0", "file install.sh 7311", "file install.sh 0"},
		{"file size above 256 MiB", "file install.sh 7311", "file install.sh 268435457"},
		{"hash in uppercase", "file install.sh 7311 0b0b", "file install.sh 7311 0B0B"},
		{"file name with a capital", "file install.sh", "file Install.sh"},
		{"file twice", "file install.sh", "file " + assetName("v1.2.3")},
		{"file line with 2 values", "file install.sh 7311 ", "file install.sh "},
	}
	refusals := make([]refusal, 0, len(cases)+4)
	for _, c := range cases {
		refusals = append(refusals, refusal{name: c.name, setup: withManifest(replace(c.old, c.new)), want: format})
	}
	refusals = append(refusals,
		refusal{name: "33 files", setup: withManifest(func(m string) string { return m + fileLines(31) }),
			want: format},
		refusal{name: "revoke after the files", setup: withManifest(func(m string) string {
			return m + "revoke " + keyID + "\n"
		}), want: format},
		refusal{name: "no line end at the end", setup: withManifest(func(m string) string {
			return strings.TrimSuffix(m, "\n")
		}), want: format},
		refusal{name: "larger than 64 KiB", setup: withManifest(func(m string) string {
			return m + strings.Repeat("x", 64<<10)
		}), want: "65536 bytes"},
	)
	runRefusals(t, newKeys(t), refusals)
}

func TestInstallTakesManifestsAtTheLimits(t *testing.T) {
	runInstalls(t, newKeys(t), []install{
		{name: "32 files and 2 revocations of other keys", setup: withManifest(func(m string) string {
			m = strings.Replace(m, "schema 23\n", "schema 23\nrevoke "+keyID+"\nrevoke "+otherID("B")+"\n", 1)
			return m + fileLines(30)
		}), version: "v1.2.3"},
		{name: "largest numbers", setup: withManifest(func(m string) string {
			m = strings.Replace(m, "schema 23", "schema 2147483647", 1)
			return m + "file big 268435456 " + strings.Repeat("c", 64) + "\n"
		}), version: "v1.2.3"},
	})
}

// revoking publishes v1.2.3 with a revoke line for the key that id picks, signed by the key that signer picks.
func revoking(signer func(k keys) releaseKey, id func(k keys) string) func(r *release, k keys, bin []byte) {
	return func(r *release, k keys, bin []byte) {
		r.publish(k, "latest/download", "v1.2.3", bin)
		m := manifestText("v1.2.3", bin, []string{assetName("v1.2.3")}, "revoke "+id(k))
		r.putManifest(signer(k), "latest/download", m)
		r.putStamp(k.stamp, "latest/download", freshStamp(m))
	}
}

func mainKey(k keys) releaseKey  { return k.main }
func spareKey(k keys) releaseKey { return k.spare }

func TestInstallChecksRevocations(t *testing.T) {
	k := newKeys(t)
	runInstalls(t, k, []install{
		{name: "the spare key revokes the main key", setup: revoking(spareKey, func(k keys) string {
			return k.main.id()
		}), version: "v1.2.3"},
	})
	runRefusals(t, k, []refusal{
		{name: "the main key revokes itself", setup: revoking(mainKey, func(k keys) string { return k.main.id() }),
			want: "the spare key did not sign it"},
		{name: "the main key revokes the spare key", setup: revoking(mainKey, func(k keys) string {
			return k.spare.id()
		}), want: "only the spare key may revoke"},
		{name: "the spare key revokes itself", setup: revoking(spareKey, func(k keys) string {
			return k.spare.id()
		}), want: "only the spare key may revoke"},
		{name: "a revocation of the timestamp key", setup: revoking(spareKey, func(k keys) string {
			return k.stamp.id()
		}), want: "only the spare key may revoke"},
	})
}

// withStamp publishes v1.2.3 as the newest release and lets change replace its timestamp.
func withStamp(change func(r *release, k keys, m []byte)) func(r *release, k keys, bin []byte) {
	return func(r *release, k keys, bin []byte) {
		change(r, k, r.publish(k, "latest/download", "v1.2.3", bin))
	}
}

// TestUnknownNewestReleaseNeedsAPerson runs without a terminal: a timestamp that does not confirm the manifest as the
// newest one stops the script, which names --version as the way to install this release.
func TestUnknownNewestReleaseNeedsAPerson(t *testing.T) {
	const want = "the newest release is unknown"
	day := 24 * time.Hour
	stamp := func(seq int, issued time.Time, validity time.Duration) func(r *release, k keys, m []byte) {
		return func(r *release, k keys, m []byte) {
			r.putStamp(k.stamp, "latest/download", timestampText(seq, m, issued, validity))
		}
	}
	runRefusals(t, newKeys(t), []refusal{
		{name: "no timestamp", setup: withStamp(func(r *release, _ keys, _ []byte) {
			r.remove("/releases/latest/download/release-timestamp")
		}), want: "--version v1.2.3"},
		{name: "expired", setup: withStamp(stamp(sequence, time.Now().Add(-8*day), 7*day)), want: want},
		{name: "valid for more than 7 days", setup: withStamp(stamp(sequence, time.Now(), 8*day)), want: want},
		{name: "another sequence", setup: withStamp(stamp(sequence-1, time.Now(), 7*day)), want: want},
		{name: "another manifest", setup: withStamp(func(r *release, k keys, m []byte) {
			r.putStamp(k.stamp, "latest/download", freshStamp(append(m, '\n')))
		}), want: want},
		{name: "signed by the main key", setup: withStamp(func(r *release, k keys, m []byte) {
			r.putStamp(k.main, "latest/download", freshStamp(m))
		}), want: want},
		{name: "signed in the release namespace", setup: withStamp(func(r *release, k keys, m []byte) {
			r.put("/releases/latest/download/release-timestamp.sig", k.stamp.sign(namespace, freshStamp(m)))
		}), want: want},
	})
}

func TestPinnedVersionSkipsTheTimestamp(t *testing.T) {
	needSSHKeygen(t)
	s, k, r := scriptForSystem(), newKeys(t), newRelease(t)
	r.publish(k, "download/v1.2.3", "v1.2.3", fakeMirror(t))
	r.remove("/releases/download/v1.2.3/release-timestamp")
	path := copyScript(t, s, t.TempDir(), testEdits(s, r, k))
	forShells(t, func(t *testing.T, sh shell) {
		res := runScript(t, sh, path, append(append([]string{"--version", "v1.2.3"}, userArgs()...), "--yes")...)
		if res.code != 0 || len(res.calls) != 2 {
			t.Fatalf("install = %d, calls %q:\n%s", res.code, res.calls, res.output)
		}
		for _, p := range r.requests() {
			if strings.Contains(p, "release-timestamp") {
				t.Errorf("a pinned version fetched %s", p)
			}
		}
	})
}

// TestSecurityKeyNeedsPresence signs with a release key on a security key: the script takes the signature only with
// the flag "user present".
func TestSecurityKeyNeedsPresence(t *testing.T) {
	k := newKeys(t)
	k.main, k.spare = newSKKey(t), newSKKey(t)
	runInstalls(t, k, []install{{name: "user present", setup: latest, version: "v1.2.3"}})
	absent := k
	absent.main.flags = 0x04
	runRefusals(t, absent, []refusal{{name: "user not present", setup: latest, want: "user present"}})
}
