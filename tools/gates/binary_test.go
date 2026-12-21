// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// peImage is an MS-DOS header whose e_lfanew at 0x3c points to sig, as in a PE image.
func peImage(sig string) string {
	head := make([]byte, 0x40)
	copy(head, "MZ")
	binary.LittleEndian.PutUint32(head[0x3c:], 0x40)
	return string(head) + sig + "rest of the image"
}

// fatHeader is a big-endian 0xcafebabe header followed by the 32-bit value n: the architecture count of a Mach-O
// universal binary, or minor and major version of a Java class file.
func fatHeader(n uint32) string {
	b := []byte("\xca\xfe\xba\xbe\x00\x00\x00\x00")
	binary.BigEndian.PutUint32(b[4:], n)
	return string(b) + "rest"
}

func TestBinaryRefusesEveryMagic(t *testing.T) {
	for _, m := range magics {
		t.Run(m.kind, func(t *testing.T) {
			content := strings.Repeat(" ", m.offset) + m.bytes + "rest of the file"
			expect(t, gateBinary(tempRepo(t, map[string]string{"bin/x.txt": content})), "bin/x.txt: "+m.kind)
		})
	}
}

func TestBinary(t *testing.T) {
	runCases(t, []gateCase{
		{"text", gateBinary, map[string]string{"a.md": "# Title\n", "empty": ""}, ""},
		{"PE image", gateBinary, map[string]string{"mirror": peImage("PE\x00\x00")}, "mirror: Windows PE executable"},
		{"text that starts with MZ", gateBinary, map[string]string{"a.txt": "MZ is a short text\n"}, ""},
		{"MZ header without PE signature", gateBinary, map[string]string{"a.txt": peImage("not PE")}, ""},
		{"MZ header pointing past the end", gateBinary, map[string]string{"a.txt": strings.Repeat("MZ", 32)}, ""},
		{"Mach-O universal binary", gateBinary, map[string]string{"a": fatHeader(2)}, "a: Mach-O universal binary"},
		{"Java class file", gateBinary, map[string]string{"A.class": fatHeader(65)}, "A.class: Java class file"},
		{"bzip2", gateBinary, map[string]string{"a.bz2": "BZh91AY&SY"}, "a.bz2: bzip2 file"},
		{"text that starts with BZh", gateBinary, map[string]string{"a.txt": "BZhello\n"}, ""},
		{"zip in test data", gateBinary, map[string]string{"internal/x/testdata/a.zip": "PK\x03\x04"}, "zip archive"},
		{"tar header too short", gateBinary, map[string]string{"a.txt": strings.Repeat("u", 258)}, ""},
		{"message names the reason", gateBinary, map[string]string{"a.o": "\x7fELF"}, "stay out of the repository"},
	})
}

// TestBinarySizeLimit uses sparse files, so the test writes almost nothing to the disk.
func TestBinarySizeLimit(t *testing.T) {
	r := tempRepo(t, map[string]string{"at-limit.txt": "", "over-limit.txt": ""})
	for name, size := range map[string]int64{"at-limit.txt": maxFileBytes, "over-limit.txt": maxFileBytes + 1} {
		if err := os.Truncate(filepath.Join(r.root, name), size); err != nil {
			t.Fatal(err)
		}
	}
	got := joined(gateBinary(r))
	if strings.Contains(got, "at-limit.txt") {
		t.Errorf("a file of exactly %d bytes was refused:\n%s", maxFileBytes, got)
	}
	if !strings.Contains(got, "over-limit.txt: 4194305 bytes, limit 4194304") {
		t.Errorf("a file one byte over the limit passed:\n%s", got)
	}
}

func TestBinaryRefusesUnreadableFile(t *testing.T) {
	r := tempRepo(t, nil)
	r.files = []string{"missing.txt"}
	expect(t, gateBinary(r), "missing.txt: cannot read")
}
