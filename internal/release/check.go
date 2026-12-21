// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"
)

// State is what an installation remembers of the manifests it accepted: the highest sequence number, which starts
// at the number built into the binary, and the release keys that a manifest revoked.
type State struct {
	Sequence uint64
	Revoked  []string
}

// Input holds the signed files as fetched, unchecked. The timestamp may be missing.
type Input struct {
	Manifest, ManifestSig   []byte
	Timestamp, TimestampSig []byte
}

// Request says which manifest counts (docs/concepts/15-updates.md, Which manifest counts).
type Request struct {
	// Version is empty for the newest release, or the tag that a person named with --version.
	Version string
	// Now is the clock of the machine, for the expiry of the timestamp. A zero Now is refused.
	Now time.Time
}

// Result is a manifest that passed the checks. Only Check makes one with a manifest, so a manifest read from
// unsigned bytes never reaches CheckFile.
type Result struct {
	manifest Manifest
	// Signer is the key id of the release key that signed the manifest.
	Signer string
	// Fresh is nil when the timestamp names this manifest as the newest one and has not expired; otherwise it is
	// the reason that the newest release is unknown. It is always nil for a named version, which skips the check.
	Fresh error
	// RevokeOnly marks a manifest below the highest sequence number that revokes the main key: it is accepted for
	// its revocation, and nothing is installed from it.
	RevokeOnly bool
	// State is the state to keep after this manifest.
	State State
}

// Manifest returns a copy of the checked manifest.
func (r Result) Manifest() Manifest {
	m := r.manifest
	m.Revoke, m.Files = slices.Clone(m.Revoke), slices.Clone(m.Files)
	return m
}

var (
	errLower     = errors.New("lower sequence number")
	errNoFresh   = errors.New("there is no release timestamp")
	errCandidate = errors.New("the newest release names a release candidate")
	errRevoke    = errors.New("release manifest: only the spare key revokes a key, and only the main key")
)

// Check runs the checks of a manifest in the order of the concept: sizes, the signature against the release keys
// and the revocations, the strict parse, the sequence number, and the freshness. Any error means: change nothing.
func Check(in Input, st State, req Request) (Result, error) {
	return check(builtin, in, st, req)
}

// Keys are public keys in SSH wire form: the release keys, main first, then spare, and the timestamp keys.
type Keys struct {
	Release, Timestamp [][]byte
}

// CheckWith is Check against other keys. Tests of other packages use it with keys of their own
// (internal/release/releasetest); the program checks with Check, against the keys inside the binary, and no setting,
// file, or flag reaches CheckWith.
func CheckWith(k Keys, in Input, st State, req Request) (Result, error) {
	return check(keyring{release: k.Release, timestamp: k.Timestamp}, in, st, req)
}

func check(keys keyring, in Input, st State, req Request) (Result, error) {
	if req.Now.IsZero() {
		return Result{}, errors.New("the check of a release manifest needs the time of the machine")
	}
	if len(in.Manifest) > MaxManifest || len(in.ManifestSig) > MaxSignature {
		return Result{}, errors.New("the release manifest or its signature is too large")
	}
	signer, err := checkSigned(in.Manifest, in.ManifestSig, NamespaceRelease, keys.release, st.Revoked)
	if err != nil {
		return Result{}, fmt.Errorf("release manifest: %w", err)
	}
	m, err := parseManifest(in.Manifest)
	if err != nil {
		return Result{}, err
	}
	revoked, err := revocation(keys, m, signer, st)
	if err != nil {
		return Result{}, err
	}
	res := Result{manifest: m, Signer: signer, State: nextState(st, m, revoked)}
	if req.Version != "" {
		if m.Version != req.Version {
			return Result{}, fmt.Errorf("release manifest: it is for %s, not %s", m.Version, printable(req.Version))
		}
		return res, nil
	}
	if m.Sequence < st.Sequence {
		if revoked == "" {
			return Result{}, fmt.Errorf("release manifest: %w: the manifest has sequence %d, but this installation "+
				"saw %d", errLower, m.Sequence, st.Sequence)
		}
		res.RevokeOnly = true
		return res, nil
	}
	if m.Candidate {
		return Result{}, fmt.Errorf("release manifest: %w %s", errCandidate, m.Version)
	}
	res.Fresh = fresh(keys, in, m, req.Now)
	return res, nil
}

// revocation checks the revoke lines (docs/concepts/15-updates.md, Keys) and returns the key id that the manifest
// revokes now, or "". A line that names a key of this program is allowed only as the spare key revoking the main
// key; any other one refuses the manifest. A line that names no key of this program has no effect: it revokes a key
// of an older release, and the manifest that carried it is still the newest one after a rotation.
func revocation(keys keyring, m Manifest, signer string, st State) (string, error) {
	var own []string
	for _, k := range slices.Concat(keys.release, keys.timestamp) {
		own = append(own, KeyID(k))
	}
	now := ""
	for _, id := range m.Revoke {
		if !slices.Contains(own, id) {
			continue
		}
		if len(keys.release) < 2 || signer != KeyID(keys.release[1]) || id != KeyID(keys.release[0]) {
			return "", errRevoke
		}
		if !slices.Contains(st.Revoked, id) {
			now = id
		}
	}
	return now, nil
}

// nextState is the state after an accepted manifest. Without a new revocation it keeps the higher sequence number.
// A new revocation adds the key and sets the number to the one of this manifest: higher numbers may come from the
// key that is revoked now, and keeping them would refuse every later manifest of the spare key.
func nextState(st State, m Manifest, revoked string) State {
	if revoked == "" {
		return State{Sequence: max(st.Sequence, m.Sequence), Revoked: slices.Clone(st.Revoked)}
	}
	return State{Sequence: m.Sequence, Revoked: append(slices.Clone(st.Revoked), revoked)}
}

// fresh checks the timestamp: its size, its signature by a timestamp key, its parse, its expiry, and that it names
// the manifest by sequence number and SHA-256. It returns the reason the newest release is unknown, or nil.
func fresh(keys keyring, in Input, m Manifest, now time.Time) error {
	if len(in.Timestamp) == 0 && len(in.TimestampSig) == 0 {
		return errNoFresh
	}
	if len(in.Timestamp) > MaxTimestamp || len(in.TimestampSig) > MaxSignature {
		return errors.New("the release timestamp or its signature is too large")
	}
	if _, err := checkSigned(in.Timestamp, in.TimestampSig, NamespaceTimestamp, keys.timestamp, nil); err != nil {
		return fmt.Errorf("release timestamp: %w", err)
	}
	t, err := parseTimestamp(in.Timestamp)
	if err != nil {
		return err
	}
	if !now.Before(t.Expires) {
		return fmt.Errorf("the release timestamp expired on %s", t.Expires.Format(timeLayout))
	}
	if t.Sequence != m.Sequence || t.Manifest != sha256.Sum256(in.Manifest) {
		return fmt.Errorf("the release timestamp names the manifest with sequence %d, not this one with %d",
			t.Sequence, m.Sequence)
	}
	return nil
}
