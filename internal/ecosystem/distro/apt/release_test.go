// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseRelease(t *testing.T) {
	text := []byte("hello\n")
	plain := releaseText("Valid-Until: Tue, 29 Dec 2026 00:00:00 UTC\n",
		file{"main/binary-amd64/Packages", text}, file{"main/by-hash/x", text}, file{"../evil", text})
	for name, raw := range map[string][]byte{"Release": plain, "InRelease": clearsign(plain)} {
		t.Run(name, func(t *testing.T) {
			rel, err := parseRelease(raw)
			if err != nil {
				t.Fatal(err)
			}
			e, ok := rel.entries["main/binary-amd64/Packages"]
			if !ok || e.sha256 != sum(text) || e.sha512 != sum512(text) || e.size != int64(len(text)) {
				t.Errorf("entry = %+v, %v", e, ok)
			}
			if _, ok := rel.entries["../evil"]; ok {
				t.Error("a path with .. is an entry")
			}
			if want := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC); !rel.validUntil.Equal(want) {
				t.Errorf("validUntil = %v, want %v", rel.validUntil, want)
			}
			if got := rel.byHash[sum(text)]; len(got) != 2 {
				t.Errorf("byHash = %v, want both paths", got)
			}
		})
	}
}

func TestParseReleaseWithoutChecksums(t *testing.T) {
	rel, err := parseRelease([]byte("Archive: trixie\nComponent: main\nArchitecture: amd64\n"))
	if err != nil || len(rel.entries) != 0 {
		t.Errorf("per-component Release: %+v, %v, want no entries", rel, err)
	}
	rel, err = parseRelease([]byte("Suite: x\nMD5Sum:\n 00000000000000000000000000000000 1 main/Packages\n"))
	if err != nil || len(rel.entries) != 0 {
		t.Errorf("MD5Sum only: %+v, %v, want no entries", rel, err)
	}
}

func TestParseReleaseDates(t *testing.T) {
	for _, d := range []string{"Tue, 29 Dec 2026 00:00:00 UTC", "Tue, 29 Dec 2026 00:00:00 +0000",
		"Tue, 29 Dec 2026 00:00:00 GMT", "Tue, 29 Dec 2026 00:00:00 Z", "Tue,  29 Dec 2026 00:00:00 UTC"} {
		rel, err := parseRelease([]byte("Suite: x\nValid-Until: " + d + "\nDate: " + d + "\n"))
		want := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
		if err != nil || !rel.validUntil.Equal(want) || !rel.date.Equal(want) {
			t.Errorf("%q: %v, %v, %v", d, rel.validUntil, rel.date, err)
		}
	}
}

// A path in both checksum fields is one entry with both checksums; Acquire-By-Hash is read case-insensitively.
func TestParseReleaseFields(t *testing.T) {
	rel, err := parseRelease([]byte("Acquire-By-Hash: Yes\nSHA256:\n " + strings.Repeat("a", 64) + " 1 x\nSHA512:\n " +
		strings.Repeat("b", 128) + " 1 x\n"))
	if err != nil || !rel.acquireByHash || rel.entries["x"].sha512 == "" || rel.entries["x"].sha256 == "" {
		t.Errorf("%+v, %v", rel, err)
	}
}

func TestParseReleaseRefuses(t *testing.T) {
	hex64 := strings.Repeat("a", 64)
	tests := []struct {
		name, text string
		err        error
	}{
		{"empty", "", errRelease},
		{"no colon", "Suite trixie\n", errRelease},
		{"empty name", ": x\n", errRelease},
		{"continuation first", " x\n", errRelease},
		{"two stanzas", "Suite: a\n\nSuite: b\n", errRelease},
		{"field twice", "Suite: a\nsuite: b\n", errField},
		{"short hash", "SHA256:\n abc 1 x\n", errEntry},
		{"upper-case hash", "SHA256:\n " + strings.Repeat("A", 64) + " 1 x\n", errEntry},
		{"two columns", "SHA256:\n " + hex64 + " 1\n", errEntry},
		{"bad size", "SHA256:\n " + hex64 + " -1 x\n", errEntry},
		{"sha512 of sha256 length", "SHA512:\n " + hex64 + " 1 x\n", errEntry},
		{"bad date", "Valid-Until: tomorrow\n", errDate},
		{"other zone", "Valid-Until: Tue, 29 Dec 2026 00:00:00 CET\n", errDate},
		{"offset", "Date: Tue, 29 Dec 2026 00:00:00 +0100\n", errDate},
		{"no zone", "Date: Tue, 29 Dec 2026 00:00:00\n", errDate},
		{"zone only", "Date: UTC\n", errDate},
		{"path twice", "SHA256:\n " + hex64 + " 1 x\n " + strings.Repeat("b", 64) + " 2 x\n", errListedTwice},
		{"long line", "Suite: " + strings.Repeat("a", maxReleaseLine) + "\n", errReleaseLines},
		{"armor without signature", armorSigned + "\nHash: SHA256\n\nSuite: a\n", errArmor},
	}
	for _, tt := range tests {
		if _, err := parseRelease([]byte(tt.text)); !errors.Is(err, tt.err) {
			t.Errorf("%s: err = %v, want %v", tt.name, err, tt.err)
		}
	}
}

func TestParseReleaseEntryLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("SHA256:\n")
	for i := range maxReleaseEntries + 1 {
		b.WriteString(" " + strings.Repeat("a", 64) + " 1 f" + strings.Repeat("x", i%7) + "/" + itoa(i) + "\n")
	}
	if _, err := parseRelease([]byte(b.String())); !errors.Is(err, errEntries) {
		t.Errorf("err = %v, want %v", err, errEntries)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var s []byte
	for ; i > 0; i /= 10 {
		s = append([]byte{byte('0' + i%10)}, s...)
	}
	return string(s)
}

// The dash escaping of a clearsigned message is removed, and the text after the signature is not read.
func TestCleartext(t *testing.T) {
	raw := armorSigned + "\r\nHash: SHA512\r\n\r\nSuite: a\r\n- -dash\r\n" + armorSignature + "\nSuite: b\n"
	got, err := cleartext([]byte(raw))
	if err != nil || string(got) != "Suite: a\n-dash\n" {
		t.Errorf("cleartext = %q, %v", got, err)
	}
}
