// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// emptySHA256 is the sha256 of no bytes (FIPS 180-4 test value, also in docs/concepts/09-storage-and-cache.md).
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestParseDigest(t *testing.T) {
	cases := []struct {
		name string
		in   string
		ok   bool
	}{
		{"lowercase hex", emptySHA256, true},
		{"all zero", strings.Repeat("0", 64), true},
		{"empty", "", false},
		{"63 characters", emptySHA256[:63], false},
		{"65 characters", emptySHA256 + "0", false},
		{"uppercase", strings.ToUpper(emptySHA256), false},
		{"one uppercase letter", "E" + emptySHA256[1:], false},
		{"prefix", "sha256:" + emptySHA256[:57], false},
		{"parent folder", "../../" + emptySHA256[6:], false},
		{"slash", emptySHA256[:32] + "/" + emptySHA256[33:], false},
		{"backslash", emptySHA256[:32] + "\\" + emptySHA256[33:], false},
		{"NUL byte", emptySHA256[:63] + "\x00", false},
		{"space", " " + emptySHA256[1:], false},
		{"letter g", "g" + emptySHA256[1:], false},
		{"device name", "NUL" + emptySHA256[3:], false},
		{"non-ASCII", "\u00e9" + emptySHA256[2:], false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, err := ParseDigest(c.in)
			if !c.ok {
				if !errors.Is(err, ErrInvalidDigest) || !d.IsZero() {
					t.Fatalf("ParseDigest(%q) = %v, %v; want ErrInvalidDigest", c.in, d, err)
				}
				return
			}
			if err != nil || d.String() != c.in || d.IsZero() {
				t.Fatalf("ParseDigest(%q) = %q, %v", c.in, d, err)
			}
		})
	}
}

func TestDigestFromBytes(t *testing.T) {
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := DigestFromBytes(make([]byte, n)); !errors.Is(err, ErrInvalidDigest) {
			t.Errorf("DigestFromBytes(%d bytes): %v, want ErrInvalidDigest", n, err)
		}
	}
	b := bytes.Repeat([]byte{0xab}, 32)
	d, err := DigestFromBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	b[0] = 0
	if got := d.Bytes(); got[0] != 0xab || len(got) != 32 {
		t.Errorf("digest shares memory with its input: %x", got)
	}
	if d.String() != strings.Repeat("ab", 32) {
		t.Errorf("String() = %q", d)
	}
}

func TestZeroDigest(t *testing.T) {
	var d Digest
	if !d.IsZero() || d.String() != "" || d.Bytes() != nil {
		t.Fatalf("zero digest: %q %v", d, d.Bytes())
	}
	s, _ := newStore(t)
	if _, err := s.openShard(AreaBlobs, d, true); !errors.Is(err, ErrInvalidDigest) {
		t.Errorf("openShard(zero): %v", err)
	}
	if _, err := s.openShard(Area(9), sum(nil), true); err == nil {
		t.Error("openShard(unknown area): no error")
	}
}

func TestAreaString(t *testing.T) {
	for a, want := range map[Area]string{AreaBlobs: "blobs", AreaQuarantine: "quarantine", Area(0): "area(0)"} {
		if a.String() != want {
			t.Errorf("Area(%d).String() = %q, want %q", int(a), a.String(), want)
		}
	}
}

func FuzzParseDigest(f *testing.F) {
	for _, s := range []string{emptySHA256, strings.ToUpper(emptySHA256), "", "../" + emptySHA256, emptySHA256 + "\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseDigest(s)
		if err != nil {
			if !d.IsZero() {
				t.Fatalf("error with a digest: %q", d)
			}
			return
		}
		if d.String() != s {
			t.Fatalf("round trip: %q -> %q", s, d)
		}
		if strings.ContainsAny(s, "/\\.:ABCDEF") {
			t.Fatalf("accepted %q", s)
		}
		again, err := DigestFromBytes(d.Bytes())
		if err != nil || again != d {
			t.Fatalf("DigestFromBytes round trip: %v", err)
		}
	})
}
