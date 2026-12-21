// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"testing"
	"time"
)

func FuzzParseManifest(f *testing.F) {
	f.Add(manifestText("v0.4.2", 17))
	f.Add(manifestText("v1.0.0-rc.1", 3, "revoke "+KeyID(nil)))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParseManifest(data)
		if err != nil {
			return
		}
		if len(m.Files) == 0 || len(m.Files) > maxFiles || m.Sequence == 0 {
			t.Errorf("accepted %+v", m)
		}
		for _, file := range m.Files {
			if !isFileName(file.Name) || file.Size < 1 || file.Size > maxFileSize {
				t.Errorf("accepted file %+v", file)
			}
		}
	})
}

func FuzzParseTimestamp(f *testing.F) {
	f.Add(timestampText(17, []byte("m"), time.Date(2026, 12, 21, 4, 0, 0, 0, time.UTC), time.Hour))
	f.Fuzz(func(t *testing.T, data []byte) {
		ts, err := ParseTimestamp(data)
		if err == nil && (!ts.Expires.After(ts.Issued) || ts.Expires.Sub(ts.Issued) > maxValidity) {
			t.Errorf("accepted %+v", ts)
		}
	})
}

// FuzzParseSignature checks that no input panics the parser, and that a parsed signature has an Ed25519 key of 32
// bytes and a signature of 64.
func FuzzParseSignature(f *testing.F) {
	ed := makeKey(false)
	sk := makeKey(true)
	f.Add(ed.sign(NamespaceRelease, []byte("m")))
	f.Add(sk.sign(NamespaceTimestamp, []byte("m")))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := parseSignature(data)
		if err != nil {
			return
		}
		if len(s.pub) != 32 || len(s.sig) != 64 || s.hash != hashSHA512 {
			t.Errorf("accepted %+v", s)
		}
		_ = s.verify([]byte("m"))
	})
}
