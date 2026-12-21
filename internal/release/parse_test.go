// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseManifest(t *testing.T) {
	m, err := ParseManifest(manifestText("v0.4.2", 17))
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "v0.4.2" || m.Candidate || m.Sequence != 17 || !m.Published.Equal(published) || m.Schema != 23 ||
		len(m.Files) != 1 || m.Files[0].Size != 7 {
		t.Errorf("manifest %+v", m)
	}
	c, err := ParseManifest(manifestText("v1.0.0-rc.2", 3, "revoke "+KeyID([]byte("a")), "revoke "+KeyID([]byte("b"))))
	if err != nil || !c.Candidate || len(c.Revoke) != 2 {
		t.Errorf("candidate: %+v %v", c, err)
	}
}

// replace changes the first line that starts with old+" " to the new line; an empty new removes it.
func replace(data []byte, old, line string) []byte {
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, old+" ") {
			if line == "" {
				lines = append(lines[:i], lines[i+1:]...)
			} else {
				lines[i] = line
			}
			break
		}
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func TestParseManifestRefuses(t *testing.T) {
	good := manifestText("v0.4.2", 17)
	hash := strings.Repeat("ab", 32)
	file := func(name, size, h string) []byte { return replace(good, "file", "file "+name+" "+size+" "+h) }
	many := strings.TrimSuffix(string(good), "\n")
	for i := 0; i < maxFiles; i++ {
		many += fmt.Sprintf("\nfile f%d 1 %s", i, hash)
	}
	cases := map[string][]byte{
		"empty":               nil,
		"no line end":         bytes.TrimSuffix(good, []byte("\n")),
		"carriage return":     bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")),
		"empty line":          append([]byte("\n"), good...),
		"double space":        replace(good, "schema", "schema  23"),
		"trailing space":      replace(good, "schema", "schema 23 "),
		"not ASCII":           replace(good, "schema", "schema 2\xc3\xa9"),
		"control character":   replace(good, "schema", "schema 2\t3"),
		"other format":        replace(good, "mirror-release-manifest", "mirror-release-manifest 2"),
		"no v":                replace(good, "version", "version 0.4.2"),
		"leading zero":        replace(good, "version", "version v0.04.2"),
		"two parts":           replace(good, "version", "version v0.4"),
		"rc zero":             replace(good, "version", "version v0.4.2-rc.0"),
		"huge part":           replace(good, "version", "version v0.4.1000000000"),
		"wrong channel":       replace(good, "channel", "channel candidate"),
		"sequence zero":       replace(good, "sequence", "sequence 0"),
		"sequence sign":       replace(good, "sequence", "sequence +17"),
		"sequence too large":  replace(good, "sequence", "sequence 9223372036854775808"),
		"sequence two values": replace(good, "sequence", "sequence 17 18"),
		"bad date":            replace(good, "published", "published 2026-02-30T09:00:00Z"),
		"date with zone":      replace(good, "published", "published 2026-12-14T09:00:00+01:00"),
		"schema negative":     replace(good, "schema", "schema -1"),
		"missing schema":      replace(good, "schema", ""),
		"bad revoke":          replace(good, "schema", "schema 23\nrevoke SHA256:abc"),
		"revoke twice":        replace(good, "schema", "schema 23\nrevoke "+KeyID(nil)+"\nrevoke "+KeyID(nil)),
		"three revokes": replace(good, "schema", "schema 23\nrevoke "+KeyID([]byte("1"))+"\nrevoke "+
			KeyID([]byte("2"))+"\nrevoke "+KeyID([]byte("3"))),
		"no file":          replace(good, "file", ""),
		"upper case name":  file("Mirror", "1", hash),
		"slash in name":    file("a/b", "1", hash),
		"dot dot":          file("..", "1", hash),
		"long name":        file(strings.Repeat("a", maxFileName+1), "1", hash),
		"size zero":        file("a", "0", hash),
		"size too large":   file("a", fmt.Sprint(maxFileSize+1), hash),
		"short hash":       file("a", "1", "abcd"),
		"upper case hash":  file("a", "1", strings.ToUpper(hash)),
		"file twice":       append(file("a", "1", hash), []byte("file a 1 "+hash+"\n")...),
		"too many files":   []byte(many + "\n"),
		"line after files": append(bytes.Clone(good), []byte("schema 1\n")...),
		"unknown line":     replace(good, "schema", "schema 23\nsigner me"),
		"too large":        append(bytes.Repeat([]byte("x"), MaxManifest), '\n'),
	}
	for name, data := range cases {
		if _, err := ParseManifest(data); err == nil {
			t.Errorf("%s: passed", name)
		}
	}
}

func TestParseTimestamp(t *testing.T) {
	issued := time.Date(2026, 12, 21, 4, 0, 0, 0, time.UTC)
	m := manifestText("v0.4.2", 17)
	ts, err := ParseTimestamp(timestampText(17, m, issued, 7*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if ts.Sequence != 17 || ts.Manifest != sha256.Sum256(m) || !ts.Expires.Equal(issued.Add(7*24*time.Hour)) {
		t.Errorf("timestamp %+v", ts)
	}
	good := timestampText(17, m, issued, time.Hour)
	for name, data := range map[string][]byte{
		"eight days":     timestampText(17, m, issued, 8*24*time.Hour),
		"expires first":  timestampText(17, m, issued, -time.Hour),
		"same time":      timestampText(17, m, issued, 0),
		"other format":   replace(good, "mirror-release-timestamp", "mirror-release-timestamp 0"),
		"bad hash":       replace(good, "manifest", "manifest "+hex.EncodeToString([]byte("short"))),
		"missing issued": replace(good, "issued", ""),
		"extra line":     append(bytes.Clone(good), []byte("note x\n")...),
		"manifest file":  m,
		"too large":      append(bytes.Repeat([]byte("x"), MaxTimestamp), '\n'),
	} {
		if _, err := ParseTimestamp(data); err == nil {
			t.Errorf("%s: passed", name)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"v0.4.2", "v0.4.1", 1}, {"v0.4.2", "v0.4.2", 0}, {"v0.10.0", "v0.9.9", 1}, {"v1.0.0-rc.1", "v1.0.0", -1},
		{"v1.0.0", "v1.0.0-rc.9", 1}, {"v1.0.0-rc.2", "v1.0.0-rc.10", -1}, {"v1.0.0-rc.3", "v1.0.0-rc.3", 0},
		{"v2.0.0-rc.1", "v1.9.9", 1},
	} {
		if got, err := CompareVersions(c.a, c.b); got != c.want || err != nil {
			t.Errorf("%s %s: %d %v, want %d", c.a, c.b, got, err, c.want)
		}
	}
	if _, err := CompareVersions("dev", "v0.1.0"); err == nil {
		t.Error("dev compared")
	}
	if _, err := CompareVersions("v0.1.0", "v0.1"); err == nil {
		t.Error("v0.1 compared")
	}
}
