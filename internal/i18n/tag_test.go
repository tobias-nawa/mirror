// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package i18n

import (
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	many := strings.Repeat("fr,", maxEntries-1)
	tests := []struct {
		header string
		want   Tag
	}{
		{"", English},
		{"de", German},
		{"DE", German},
		{"en", English},
		{"de-AT", German},
		{"de-CH-1996", German},
		{"en-US,en;q=0.9", English},
		{"de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7", German},
		{"en-US,en;q=0.9,de;q=0.8", English},
		{"fr-FR,fr;q=0.9,de;q=0.8,en;q=0.7", German},
		{"fr", English},
		{"fr, de;q=0.1", German},
		{"en;q=0.5, de;q=0.6", German},
		{"en;q=0.5, de;q=0.5", English},
		{"de;q=0.5, en;q=0.5", German},
		{"de;q=0", English},
		{"de;q=0.000", English},
		{"de;q=0.001", German},
		{"de;Q=1", German},
		{"de;q=1.000", German},
		{"de;q=1.", German},
		{"*", English},
		{"*;q=0.5, de;q=0.6", German},
		{"de;q=0.4, *;q=0.5", English},
		{" de ; q=0.5 ,\ten\t;\tq=0.4", German},
		{",,de,,", German},
		{"de-at;q=0.8, en-gb;q=0.9", English},
		{"zh-Hant-TW, de;q=0.2", German},
		{many + "de", German},
		{many + "fr,de", English},
		{strings.Repeat(" ", maxHeaderLen-2) + "de", German},
		{strings.Repeat(" ", maxHeaderLen-1) + "de", English},
		// A header that breaks the grammar is ignored as a whole.
		{"de;q=2", English},
		{"de;q=1.001", English},
		{"de;q=0.5555", English},
		{"de;q=", English},
		{"de;q=.5", English},
		{"de;q=0.a", English},
		{"de;q=-1", English},
		{"de;q", English},
		{"de;level=1", English},
		{"de;q=0.5;q=0.6", English},
		{"de, 1de", English},
		{"de, d_e", English},
		{"de, deutschland", English},
		{"de, de-", English},
		{"de, de--at", English},
		{"de, de-abcdefghi", English},
		{"de, ;q=0.5", English},
		{"de, **", English},
		{"de, de\u00e4", English},
		{"de, de\x00", English},
	}
	for _, tt := range tests {
		if got := Match(tt.header); got != tt.want {
			t.Errorf("Match(%q) = %v, want %v", tt.header, got, tt.want)
		}
	}
}

func TestParseTag(t *testing.T) {
	tests := []struct {
		in     string
		want   Tag
		wantOK bool
	}{
		{"en", English, true},
		{"de", German, true},
		{"de-AT", German, true},
		{"DE-at", German, true},
		{"en-GB", English, true},
		{"fr", English, false},
		{"", English, false},
		{"*", English, false},
		{"de_AT", English, false},
		{"de;q=1", English, false},
		{" de", English, false},
		{strings.Repeat("de-", 400) + "de", English, false},
	}
	for _, tt := range tests {
		got, ok := ParseTag(tt.in)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("ParseTag(%q) = %v, %v; want %v, %v", tt.in, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestTagString(t *testing.T) {
	for tag, want := range map[Tag]string{English: "en", German: "de", Tag(9): "en"} {
		if got := tag.String(); got != want {
			t.Errorf("Tag(%d).String() = %q, want %q", uint8(tag), got, want)
		}
	}
}

func FuzzMatch(f *testing.F) {
	for _, seed := range []string{"", "de", "de-AT;q=0.9, en;q=0.8", "*;q=0.1", "fr,,de;Q=1.", "de;q=0.5;q=1",
		strings.Repeat("de,", 40)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		got := Match(header)
		if got >= numTags {
			t.Fatalf("Match(%q) = %d, not a known language", header, got)
		}
		if len(header) > maxHeaderLen && got != English {
			t.Fatalf("Match of a %d byte header = %v, want English", len(header), got)
		}
		if tag, ok := ParseTag(header); tag >= numTags || (!ok && tag != English) {
			t.Fatalf("ParseTag(%q) = %v, %v", header, tag, ok)
		}
	})
}
