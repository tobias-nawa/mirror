// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"strings"
	"testing"
)

func TestParseRecord(t *testing.T) {
	const m, v = "example.com/m", "v1.0.0"
	zipLine := m + " " + v + " h1:" + zipH1
	modLine := m + " " + v + "/go.mod h1:" + modH1
	tests := []struct {
		name     string
		rec      string
		zip, mod string
		ok       bool
	}{
		{"both", zipLine + "\n" + modLine + "\n", zipH1, modH1, true},
		{"no final newline", zipLine + "\n" + modLine, zipH1, modH1, true},
		{"zip only", zipLine + "\n", zipH1, "", true},
		{"empty", "", "", "", true},
		{"same line twice", zipLine + "\n" + zipLine + "\n", zipH1, "", true},
		{"future algorithm skipped", zipLine + "\n" + m + " " + v + " h2:abc\n", zipH1, "", true},
		{"two values", zipLine + "\n" + m + " " + v + " h1:" + modH1 + "\n", "", "", false},
		{"other module", "example.com/x " + v + " h1:" + zipH1 + "\n", "", "", false},
		{"other version", m + " v1.0.1 h1:" + zipH1 + "\n", "", "", false},
		{"other version, future algorithm", m + " v9.9.9 h2:zzz\n" + zipLine + "\n", "", "", false},
		{"other file, future algorithm", m + " " + v + "/x.mod h2:zzz\n", "", "", false},
		{"other file", m + " " + v + "/x.mod h1:" + zipH1 + "\n", "", "", false},
		{"two fields", m + " h1:" + zipH1 + "\n", "", "", false},
		{"double space", m + "  " + v + " h1:" + zipH1 + "\n", "", "", false},
		{"not base64", m + " " + v + " h1:" + strings.Repeat("!", 44) + "\n", "", "", false},
		{"short hash", m + " " + v + " h1:AAAA\n", "", "", false},
		{"carriage return", zipLine + "\r\n", "", "", false},
		{"too large", strings.Repeat(zipLine+"\n", maxRecordBytes/len(zipLine)+1), "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			zip, mod, err := parseRecord([]byte(tt.rec), m, v)
			if (err == nil) != tt.ok {
				t.Fatalf("parseRecord error = %v, want ok %v", err, tt.ok)
			}
			if zip != tt.zip || mod != tt.mod {
				t.Fatalf("parseRecord = %q, %q, want %q, %q", zip, mod, tt.zip, tt.mod)
			}
		})
	}
}
