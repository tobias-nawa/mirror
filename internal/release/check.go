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
	// Now is the clock of the machine, for the expiry of the timestamp.
	Now time.Time
}

// Result is a manifest that passed the checks.
type Result struct {
	Manifest Manifest
	// Signer is the key id of the release key that signed the manifest.
	Signer string
	// Fresh is nil when the timestamp names this manifest as the newest one and has not expired; otherwise it is
	// the reason that the newest release is unknown. It is always nil for a named version, which skips the check.
	Fresh error
	// RevokeOnly marks a manifest below the highest sequence number that revokes a key: it is accepted for its
	// revocation, and nothing is installed from it.
	RevokeOnly bool
	// State is the state to keep after this manifest.
	State State
}

var (
	errLower     = errors.New("lower sequence number")
	errNoFresh   = errors.New("there is no release timestamp")
	errCandidate = errors.New("the newest release names a release candidate")
)

// Check runs the checks of a manifest in the order of the concept: sizes, the signature against the release keys
// and the revocations, the strict parse, the sequence number, and the freshness. Any error means: change nothing.
func Check(in Input, st State, req Request) (Result, error) {
	return check(builtin, in, st, req)
}

func check(keys keyring, in Input, st State, req Request) (Result, error) {
	if len(in.Manifest) > MaxManifest || len(in.ManifestSig) > MaxSignature {
		return Result{}, errors.New("the release manifest or its signature is too large")
	}
	signer, err := checkSigned(in.Manifest, in.ManifestSig, NamespaceRelease, keys.release, st.Revoked)
	if err != nil {
		return Result{}, fmt.Errorf("release manifest: %w", err)
	}
	m, err := ParseManifest(in.Manifest)
	if err != nil {
		return Result{}, err
	}
	if slices.Contains(m.Revoke, signer) {
		return Result{}, errors.New("release manifest: it revokes the key that signed it")
	}
	res := Result{Manifest: m, Signer: signer, State: nextState(st, m)}
	if req.Version != "" {
		if m.Version != req.Version {
			return Result{}, fmt.Errorf("release manifest: it is for %s, not %s", m.Version, printable(req.Version))
		}
		return res, nil
	}
	if m.Sequence < st.Sequence {
		if len(res.State.Revoked) == len(st.Revoked) {
			return Result{}, fmt.Errorf("release manifest: %w: the manifest has sequence %d, but this installation "+
				"saw %d", errLower, m.Sequence, st.Sequence)
		}
		// Higher numbers may come from the key that is revoked now, so the count starts again here.
		res.RevokeOnly, res.State.Sequence = true, m.Sequence
		return res, nil
	}
	if m.Candidate {
		return Result{}, fmt.Errorf("release manifest: %w %s", errCandidate, m.Version)
	}
	res.Fresh = fresh(keys, in, m, req.Now)
	return res, nil
}

// nextState is the state after an accepted manifest: the higher sequence number and its new revocations.
func nextState(st State, m Manifest) State {
	next := State{Sequence: max(st.Sequence, m.Sequence), Revoked: slices.Clone(st.Revoked)}
	for _, id := range m.Revoke {
		if !slices.Contains(next.Revoked, id) {
			next.Revoked = append(next.Revoked, id)
		}
	}
	return next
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
	t, err := ParseTimestamp(in.Timestamp)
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
