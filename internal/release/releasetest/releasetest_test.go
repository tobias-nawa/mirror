// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package releasetest

import (
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/release"
)

// TestSignedReleasePasses checks that the files of this package pass the checks of the package release.
func TestSignedReleasePasses(t *testing.T) {
	s := NewSigner()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for _, r := range []Release{
		{Version: "v0.4.2", Sequence: 17, Published: now, Schema: 3, Files: map[string][]byte{"a": []byte("1"),
			"b": []byte("22")}},
		{Version: "v0.5.0-rc.1", Sequence: 18, Published: now, Files: map[string][]byte{"a": []byte("1")},
			Revoke: []string{release.KeyID([]byte("old"))}},
	} {
		f := s.Folder(r, now.Add(-time.Hour))
		in := release.Input{Manifest: f["release-manifest"], ManifestSig: f["release-manifest.sig"],
			Timestamp: f["release-timestamp"], TimestampSig: f["release-timestamp.sig"]}
		res, err := release.CheckWith(s.Keys(), in, release.State{}, release.Request{Version: r.Version, Now: now})
		if err != nil {
			t.Fatalf("%s: %v", r.Version, err)
		}
		if got := res.Manifest(); got.Version != r.Version || len(got.Files) != len(r.Files) {
			t.Errorf("%+v", got)
		}
		if string(f["a"]) != "1" {
			t.Error("the files of the release are missing")
		}
	}
	m := Manifest(Release{Version: "v1.0.0", Sequence: 1, Published: now, Files: map[string][]byte{"a": nil}})
	ts := Timestamp(1, m, now.Add(-time.Minute), time.Hour)
	in := release.Input{Manifest: m, ManifestSig: s.Main.Sign(release.NamespaceRelease, m), Timestamp: ts,
		TimestampSig: s.Stamp.Sign(release.NamespaceTimestamp, ts)}
	if _, err := release.CheckWith(s.Keys(), in, release.State{}, release.Request{Now: now}); err == nil {
		t.Error("a file of 0 bytes passed")
	}
}
