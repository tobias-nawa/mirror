// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// maxFileBytes is the largest file the repository takes. The largest file that belongs here is the password list
// internal/auth/common-passwords.txt at about 2.1 MB; 4 MiB leaves it room to grow, and stays far below a build of
// the server (more than 20 MB). Git keeps every version of a file forever, so every clone pays for a large one.
const maxFileBytes = 4 << 20

// headBytes is how much of a file the magic numbers need: the tar magic ends at offset 262.
const headBytes = 512

// magic is a byte sequence at a fixed offset that marks a file format.
type magic struct {
	kind   string
	offset int
	bytes  string
}

// magics are the formats of executables, object files, and archives. A Mach-O universal binary and a Java class
// file share their magic; machOOrJava tells them apart, and both are refused.
var magics = []magic{
	// elf(5), e_ident: EI_MAG0 to EI_MAG3.
	{"ELF executable or object file", 0, "\x7fELF"},
	// mach-o/loader.h: MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64.
	{"Mach-O executable or object file", 0, "\xfe\xed\xfa\xce"},
	{"Mach-O executable or object file", 0, "\xce\xfa\xed\xfe"},
	{"Mach-O executable or object file", 0, "\xfe\xed\xfa\xcf"},
	{"Mach-O executable or object file", 0, "\xcf\xfa\xed\xfe"},
	// mach-o/fat.h: FAT_MAGIC_64 and FAT_CIGAM.
	{"Mach-O universal binary", 0, "\xca\xfe\xba\xbf"},
	{"Mach-O universal binary", 0, "\xbe\xba\xfe\xca"},
	// WebAssembly Core Specification, binary format, Modules: the magic "\0asm".
	{"WebAssembly module", 0, "\x00asm"},
	// ar(5): the archive magic "!<arch>\n", and "!<thin>\n" of GNU thin archives (binutils, ar).
	{"ar archive (static library or .deb package)", 0, "!<arch>\n"},
	{"ar archive (static library or .deb package)", 0, "!<thin>\n"},
	// PKWARE APPNOTE.TXT 4.3.7, 4.3.16, and 8.5.3: the signatures of a local file header, of the end of central
	// directory record (an empty archive), and of a spanned archive.
	{"zip archive (also jar, wheel, nupkg, apk)", 0, "PK\x03\x04"},
	{"zip archive (also jar, wheel, nupkg, apk)", 0, "PK\x05\x06"},
	{"zip archive (also jar, wheel, nupkg, apk)", 0, "PK\x07\x08"},
	// RFC 1952, 2.3.1: ID1 and ID2.
	{"gzip file", 0, "\x1f\x8b"},
	// The .xz File Format, 2.1.1.1: Header Magic Bytes.
	{"xz file", 0, "\xfd7zXZ\x00"},
	// RFC 8878, 3.1.1: Magic_Number 0xFD2FB528, little-endian.
	{"zstd file", 0, "\x28\xb5\x2f\xfd"},
	// 7-Zip DOC/7zFormat.txt, SignatureHeader: kSignature.
	{"7z archive", 0, "7z\xbc\xaf\x27\x1c"},
	// LZ4 Frame Format Description, General Structure: Magic Number 0x184D2204, little-endian.
	{"lz4 file", 0, "\x04\x22\x4d\x18"},
	// POSIX.1-2024, pax, ustar Interchange Format: magic "ustar" at offset 257.
	{"tar archive", 257, "ustar"},
}

// gateBinary keeps build outputs, archives, and large files out of the repository. A binary cannot be reviewed,
// and a committed one stays in every clone. Test data that a test needs as an archive is kept as text and built by
// the test.
func gateBinary(r *repo) []finding {
	var out []finding
	for _, p := range r.files {
		if msg := checkBinary(filepath.Join(r.root, filepath.FromSlash(p))); msg != "" {
			out = append(out, finding{p, 0, msg})
		}
	}
	return out
}

// checkBinary returns why the file may not be in the repository, or "" when it may. A file that cannot be read is
// refused, so that an unknown state never passes.
func checkBinary(name string) string {
	f, err := os.Open(name)
	if err != nil {
		return "cannot read: " + err.Error()
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "cannot read: " + err.Error()
	}
	if info.Size() > maxFileBytes {
		return fmt.Sprintf("%d bytes, limit %d (4 MiB): large files stay out of the repository", info.Size(), maxFileBytes)
	}
	head := make([]byte, headBytes)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "cannot read: " + err.Error()
	}
	if kind := fileKind(f, head[:n]); kind != "" {
		return kind + ": executables, object files, and archives stay out of the repository; keep test data as " +
			"text and build the archive in the test"
	}
	return ""
}

// fileKind names the format of an executable, object file, or archive from its first bytes, or returns "".
func fileKind(f io.ReaderAt, head []byte) string {
	for _, m := range magics {
		if len(head) >= m.offset+len(m.bytes) && string(head[m.offset:m.offset+len(m.bytes)]) == m.bytes {
			return m.kind
		}
	}
	if bytes.HasPrefix(head, []byte("\xca\xfe\xba\xbe")) {
		return machOOrJava(head)
	}
	if isBzip2(head) {
		return "bzip2 file"
	}
	if isPE(f, head) {
		return "Windows PE executable or DLL"
	}
	return ""
}

// machOOrJava tells a Mach-O universal binary (mach-o/fat.h: FAT_MAGIC, then nfat_arch) from a Java class file
// (JVM Specification 4.1: magic, then minor_version and major_version, where major_version is 45 or more). Like
// the cafebabe rule of file(1), an architecture count below 20 means Mach-O.
func machOOrJava(head []byte) string {
	if len(head) >= 8 && binary.BigEndian.Uint32(head[4:8]) < 20 {
		return "Mach-O universal binary"
	}
	return "Java class file"
}

// isBzip2 matches "BZh" and the block size digit 1 to 9 (bzip2 1.0.8, bzlib_private.h: BZ_HDR_B, BZ_HDR_Z,
// BZ_HDR_h, and BZ_HDR_0 plus the block size).
func isBzip2(head []byte) bool {
	return len(head) >= 4 && string(head[:3]) == "BZh" && head[3] >= '1' && head[3] <= '9'
}

// isPE matches a PE image: the MS-DOS header "MZ", and the signature "PE\0\0" at the file offset stored at 0x3c
// (Microsoft PE Format, "Signature (Image Only)"). A text file that starts with "MZ" has no such signature.
func isPE(f io.ReaderAt, head []byte) bool {
	if len(head) < 0x40 || string(head[:2]) != "MZ" {
		return false
	}
	sig := make([]byte, 4)
	_, err := f.ReadAt(sig, int64(binary.LittleEndian.Uint32(head[0x3c:0x40])))
	return err == nil && string(sig) == "PE\x00\x00"
}
