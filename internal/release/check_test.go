// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

func TestCheckNewest(t *testing.T) {
	r := newRelease(t)
	for _, signer := range []testKey{r.main, r.spare} {
		m := manifestText("v0.4.2", 17)
		res, err := check(r.keys, r.input(signer, m, 17, now), State{Sequence: 12}, Request{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if res.Fresh != nil || res.RevokeOnly || res.Signer != KeyID(signer.blob) || res.State.Sequence != 17 ||
			res.Manifest().Version != "v0.4.2" {
			t.Errorf("result %+v", res)
		}
	}
	// The same manifest again is fine: the daily check sees it every day.
	m := manifestText("v0.4.2", 17)
	if _, err := check(r.keys, r.input(r.main, m, 17, now), State{Sequence: 17}, Request{Now: now}); err != nil {
		t.Error(err)
	}
}

func TestCheckRefuses(t *testing.T) {
	r := newRelease(t)
	m := manifestText("v0.4.2", 17)
	stranger := newKey(t, false)
	for name, c := range map[string]struct {
		in   func() Input
		st   State
		req  Request
		want string
	}{
		"no key built in": {in: func() Input { return r.input(r.main, m, 17, now) }, want: "no key"},
		"wrong signature": {in: func() Input {
			in := r.input(r.main, m, 17, now)
			in.Manifest = manifestText("v0.4.3", 17)
			return in
		}, want: "does not match"},
		"broken signature": {in: func() Input {
			return Input{Manifest: m, ManifestSig: []byte("signature")}
		}, want: "begin or the end line"},
		"wrong namespace": {in: func() Input {
			return Input{Manifest: m, ManifestSig: r.main.sign(NamespaceTimestamp, m)}
		}, want: "namespace"},
		"timestamp key": {in: func() Input {
			return Input{Manifest: m, ManifestSig: r.stamp.sign(NamespaceRelease, m)}
		}, want: "not a key of"},
		"unknown key": {in: func() Input {
			return Input{Manifest: m, ManifestSig: stranger.sign(NamespaceRelease, m)}
		}, want: "not a key of"},
		"revoked key": {in: func() Input { return r.input(r.main, m, 17, now) },
			st: State{Revoked: []string{KeyID(r.main.blob)}}, want: "revoked"},
		"lower sequence": {in: func() Input { return r.input(r.main, m, 17, now) }, st: State{Sequence: 18},
			want: "has sequence 17, but this installation saw 18"},
		"candidate as newest": {in: func() Input {
			c := manifestText("v0.5.0-rc.1", 18)
			return r.input(r.main, c, 18, now)
		}, want: "release candidate"},
		"other version": {in: func() Input { return r.input(r.main, m, 17, now) }, req: Request{Version: "v0.4.1"},
			want: "not v0.4.1"},
		"too large": {in: func() Input {
			return Input{Manifest: make([]byte, MaxManifest+1), ManifestSig: r.main.sign(NamespaceRelease, m)}
		}, want: "too large"},
		"broken manifest": {in: func() Input {
			b := []byte("mirror-release-manifest 2\n")
			return Input{Manifest: b, ManifestSig: r.main.sign(NamespaceRelease, b)}
		}, want: "format version"},
	} {
		keys := r.keys
		if name == "no key built in" {
			keys = builtin
		}
		if c.req.Now.IsZero() {
			c.req.Now = now
		}
		if _, err := check(keys, c.in(), c.st, c.req); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// TestCheckBuiltinFailsClosed checks that the program refuses every manifest until the keys are built in.
func TestCheckBuiltinFailsClosed(t *testing.T) {
	r := newRelease(t)
	m := manifestText("v0.4.2", 17)
	if _, err := Check(r.input(r.main, m, 17, now), State{}, Request{Now: now}); err == nil {
		t.Error("a manifest passed without keys built in")
	}
}

func TestCheckFreshness(t *testing.T) {
	r := newRelease(t)
	m := manifestText("v0.4.2", 17)
	other := manifestText("v0.4.2", 16)
	for name, c := range map[string]struct {
		change func(*Input)
		want   string
	}{
		"missing": {func(in *Input) { in.Timestamp, in.TimestampSig = nil, nil }, "no release timestamp"},
		"expired": {func(in *Input) {
			in.Timestamp = timestampText(17, m, now.Add(-8*24*time.Hour), 7*24*time.Hour)
			in.TimestampSig = r.stamp.sign(NamespaceTimestamp, in.Timestamp)
		}, "expired on"},
		"other manifest": {func(in *Input) {
			in.Timestamp = timestampText(17, other, now, time.Hour)
			in.TimestampSig = r.stamp.sign(NamespaceTimestamp, in.Timestamp)
		}, "names the manifest"},
		"other sequence": {func(in *Input) {
			in.Timestamp = timestampText(18, m, now, time.Hour)
			in.TimestampSig = r.stamp.sign(NamespaceTimestamp, in.Timestamp)
		}, "names the manifest"},
		"signed by a release key": {func(in *Input) {
			in.TimestampSig = r.main.sign(NamespaceTimestamp, in.Timestamp)
		}, "not a key of"},
		"release namespace": {func(in *Input) {
			in.TimestampSig = r.stamp.sign(NamespaceRelease, in.Timestamp)
		}, "namespace"},
		"too large": {func(in *Input) { in.Timestamp = make([]byte, MaxTimestamp+1) }, "too large"},
		"broken": {func(in *Input) {
			in.Timestamp = []byte("mirror-release-timestamp 1\n")
			in.TimestampSig = r.stamp.sign(NamespaceTimestamp, in.Timestamp)
		}, "want the line"},
	} {
		in := r.input(r.main, m, 17, now)
		c.change(&in)
		res, err := check(r.keys, in, State{}, Request{Now: now})
		if err != nil {
			t.Fatalf("%s: a failed timestamp refused the manifest: %v", name, err)
		}
		if res.Fresh == nil || !strings.Contains(res.Fresh.Error(), c.want) {
			t.Errorf("%s: fresh %v, want %q", name, res.Fresh, c.want)
		}
	}
}

// TestCheckPinned checks that a named version skips the sequence number and the freshness, and nothing else.
func TestCheckPinned(t *testing.T) {
	r := newRelease(t)
	m := manifestText("v0.4.1", 12)
	in := r.input(r.main, m, 12, now)
	in.Timestamp, in.TimestampSig = nil, nil
	res, err := check(r.keys, in, State{Sequence: 17}, Request{Version: "v0.4.1", Now: now})
	if err != nil || res.Fresh != nil || res.State.Sequence != 17 {
		t.Fatalf("pinned: %+v %v", res, err)
	}
	c := manifestText("v0.5.0-rc.1", 18)
	if _, err := check(r.keys, r.input(r.main, c, 18, now), State{},
		Request{Version: "v0.5.0-rc.1", Now: now}); err != nil {
		t.Errorf("a named release candidate: %v", err)
	}
	if _, err := check(r.keys, in, State{Revoked: []string{KeyID(r.main.blob)}},
		Request{Version: "v0.4.1", Now: now}); err == nil {
		t.Error("a named version passed with a revoked key")
	}
}

// TestCheckRevocation checks that the spare key revokes the main key below the highest sequence number, that the
// state keeps it, and that a manifest cannot revoke its own key.
func TestCheckRevocation(t *testing.T) {
	r := newRelease(t)
	mainID := KeyID(r.main.blob)
	m := manifestText("v0.4.3", 20, "revoke "+mainID)
	res, err := check(r.keys, r.input(r.spare, m, 20, now), State{Sequence: 900}, Request{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if !res.RevokeOnly || res.State.Sequence != 20 || !slices.Equal(res.State.Revoked, []string{mainID}) {
		t.Errorf("result %+v", res)
	}
	next := manifestText("v0.4.4", 21)
	if _, err := check(r.keys, r.input(r.main, next, 21, now), res.State, Request{Now: now}); err == nil {
		t.Error("the revoked main key still signs")
	}
	if _, err := check(r.keys, r.input(r.spare, next, 21, now), res.State, Request{Now: now}); err != nil {
		t.Errorf("the spare key after the revocation: %v", err)
	}
	// A revocation that is known already gives no reason to accept a lower number.
	if _, err := check(r.keys, r.input(r.spare, m, 20, now), State{Sequence: 900, Revoked: []string{mainID}},
		Request{Now: now}); !errors.Is(err, errLower) {
		t.Errorf("a known revocation below the number: %v", err)
	}
}

// TestCheckRevokeRules checks that a revoke line naming a key of this program passes only as the spare key revoking
// the main key, so a thief with the main key cannot remove the spare key.
func TestCheckRevokeRules(t *testing.T) {
	r := newRelease(t)
	mainID, spareID, stampID := KeyID(r.main.blob), KeyID(r.spare.blob), KeyID(r.stamp.blob)
	for name, c := range map[string]struct {
		signer testKey
		revoke string
	}{
		"main revokes the spare key": {r.main, spareID},
		"main revokes itself":        {r.main, mainID},
		"spare revokes itself":       {r.spare, spareID},
		"spare revokes a stamp key":  {r.spare, stampID},
	} {
		m := manifestText("v0.4.3", 20, "revoke "+c.revoke)
		for _, st := range []State{{}, {Sequence: 900}} {
			if _, err := check(r.keys, r.input(c.signer, m, 20, now), st, Request{Now: now}); !errors.Is(err,
				errRevoke) {
				t.Errorf("%s at %d: %v", name, st.Sequence, err)
			}
			_, err := check(r.keys, r.input(c.signer, m, 20, now), st, Request{Version: "v0.4.3", Now: now})
			if !errors.Is(err, errRevoke) {
				t.Errorf("%s at %d, pinned: %v", name, st.Sequence, err)
			}
		}
	}
	// With a single release key there is no spare key, so no revoke line of its own passes.
	one := keyring{release: r.keys.release[:1], timestamp: r.keys.timestamp}
	m := manifestText("v0.4.3", 20, "revoke "+mainID)
	if _, err := check(one, r.input(r.main, m, 20, now), State{}, Request{Now: now}); !errors.Is(err, errRevoke) {
		t.Errorf("a revocation without a spare key: %v", err)
	}
}

// TestCheckRevokeUnknownKey checks that a revoke line for a key that is not in this program has no effect: it
// neither lowers the sequence number nor lands in the state, so a replayed rotation manifest reopens no rollback.
func TestCheckRevokeUnknownKey(t *testing.T) {
	r := newRelease(t)
	old := newKey(t, false)
	m := manifestText("v0.4.3", 20, "revoke "+KeyID(old.blob))
	if _, err := check(r.keys, r.input(r.spare, m, 20, now), State{Sequence: 900}, Request{Now: now}); !errors.Is(
		err, errLower) {
		t.Errorf("a replayed revocation below the number: %v", err)
	}
	res, err := check(r.keys, r.input(r.spare, m, 20, now), State{Sequence: 12}, Request{Now: now})
	if err != nil || res.RevokeOnly || res.State.Sequence != 20 || len(res.State.Revoked) != 0 {
		t.Errorf("an unknown revocation above the number: %+v %v", res, err)
	}
	pinned, err := check(r.keys, r.input(r.spare, m, 20, now), State{Sequence: 900},
		Request{Version: "v0.4.3", Now: now})
	if err != nil || pinned.State.Sequence != 900 || len(pinned.State.Revoked) != 0 {
		t.Errorf("an unknown revocation, pinned: %+v %v", pinned, err)
	}
	// After a rotation the binary holds the old spare key as its main key, and the rotation manifest, signed by
	// that key, is still the newest one: it passes.
	rotated := keyring{release: [][]byte{r.spare.blob, newKey(t, true).blob}, timestamp: r.keys.timestamp}
	rot := manifestText("v0.5.0", 30, "revoke "+KeyID(r.main.blob))
	if _, err := check(rotated, r.input(r.spare, rot, 30, now), State{Sequence: 30, Revoked: []string{
		KeyID(r.main.blob)}}, Request{Now: now}); err != nil {
		t.Errorf("the rotation manifest after the rotation: %v", err)
	}
}

// TestCheckPinnedRevocation checks that a named version that revokes the main key resets the number as the daily
// check does.
func TestCheckPinnedRevocation(t *testing.T) {
	r := newRelease(t)
	mainID := KeyID(r.main.blob)
	m := manifestText("v0.4.3", 20, "revoke "+mainID)
	res, err := check(r.keys, r.input(r.spare, m, 20, now), State{Sequence: 900}, Request{Version: "v0.4.3",
		Now: now})
	if err != nil || res.State.Sequence != 20 || !slices.Equal(res.State.Revoked, []string{mainID}) {
		t.Errorf("pinned revocation: %+v %v", res, err)
	}
}

// TestCheckNeedsTime checks that a zero clock is refused: with it no timestamp would ever expire.
func TestCheckNeedsTime(t *testing.T) {
	r := newRelease(t)
	m := manifestText("v0.4.2", 17)
	for _, req := range []Request{{}, {Version: "v0.4.2"}} {
		if _, err := check(r.keys, r.input(r.main, m, 17, now), State{}, req); err == nil ||
			!strings.Contains(err.Error(), "time of the machine") {
			t.Errorf("%+v: %v", req, err)
		}
	}
}

// TestResultManifestIsACopy checks that a change to the returned manifest does not reach CheckFile.
func TestResultManifestIsACopy(t *testing.T) {
	r := newRelease(t)
	res, err := check(r.keys, r.input(r.main, manifestText("v0.4.2", 17), 17, now), State{}, Request{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	name := BinaryName("v0.4.2", "linux", "amd64")
	m := res.Manifest()
	m.Files[0].SHA256 = sha256.Sum256([]byte("other"))
	if err := res.CheckFile(name, strings.NewReader("program")); err != nil {
		t.Errorf("the change reached the result: %v", err)
	}
}

func TestSecurityKeyNeedsTouch(t *testing.T) {
	r := newRelease(t)
	m := manifestText("v0.4.2", 17)
	in := r.input(r.spare, m, 17, now)
	in.ManifestSig = r.spare.signParts(sigParts{namespace: NamespaceRelease, flags: 0x04}, m)
	if _, err := check(r.keys, in, State{}, Request{Now: now}); err == nil ||
		!strings.Contains(err.Error(), "touched") {
		t.Errorf("a signature without user presence: %v", err)
	}
}
