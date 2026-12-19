// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"hash"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sizes the go command enforces on a module zip (https://go.dev/ref/mod#zip-files and the constants MaxZipFile,
// MaxGoMod, and MaxLICENSE of https://pkg.go.dev/golang.org/x/mod/zip#pkg-constants): 500 MiB for the zip and for
// its files after decompression, 16 MiB for the go.mod and the LICENSE file in the module root.
const (
	goMaxZip     = 500 << 20
	goMaxRootDoc = 16 << 20
)

// fileSum is one line of a dirhash Hash1: the SHA-256 of a file and its name.
type fileSum struct {
	name string
	sum  [sha256.Size]byte
}

// GoZipHash returns the h1 hash of the Go module zip in r, which has size bytes, as the go command computes it
// for go.sum (dirhash.HashZip with Hash1, https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash#Hash1): the SHA-256 of
// the lines "<hex SHA-256 of the content>  <entry name>\n" of every entry, sorted by name, in standard base64 with
// padding. The result is the text after "h1:" in a go.sum line. A directory entry is hashed as an empty file
// under its name with the slash, as dirhash.HashZip does.
//
// The zip is read with WalkZip under lim, with the input and the total size capped at the 500 MiB the go command
// allows. On top of the rules of WalkZip, which refuse duplicate names and names with a control character such
// as a newline, the zip must follow the rules of a module zip: every name starts with "<module>@<version>/" (rule
// go-prefix), the rest of the name holds only the characters the go command allows in a file path (rule
// go-file-name), a file named go.mod in any case is the go.mod of the module root (rule go-mod), and that go.mod
// and the LICENSE in the module root have at most 16 MiB (limit entry-size). module and version are the checked
// values of the request; the caller validates them.
//
// An error is the one WalkZip returns, or an error for a module and version that do not make a valid prefix.
func GoZipHash(ctx context.Context, r io.ReaderAt, size int64, module, version string, lim Limits) (string, error) {
	prefix := module + "@" + version + "/"
	if module == "" || version == "" || checkName(prefix, true) != "" {
		return "", fmt.Errorf("archive: module %q and version %q do not make a module zip prefix", module, version)
	}
	lim.MaxInputSize = min(lim.MaxInputSize, goMaxZip)
	lim.MaxTotalSize = min(lim.MaxTotalSize, goMaxZip)
	var files []fileSum
	h := sha256.New()
	err := WalkZip(ctx, r, size, lim, func(e Entry, content io.Reader) error {
		if err := checkGoEntry(e, prefix); err != nil {
			return err
		}
		h.Reset()
		if _, err := io.Copy(h, content); err != nil {
			return err
		}
		files = append(files, fileSum{name: e.Name, sum: [sha256.Size]byte(h.Sum(nil))})
		return nil
	})
	if err != nil {
		return "", err
	}
	return hash1(files)
}

// GoModHash returns the h1 hash of a go.mod file as the go command computes it for the "/go.mod" line of go.sum:
// Hash1 over the single name "go.mod" (cmd/go/internal/modfetch/fetch.go, goModSum). sum is the SHA-256 of the
// .mod file, which the core computes anyway, so the file is not read twice.
func GoModHash(sum [sha256.Size]byte) string {
	h := sha256.New()
	writeLine(h, fileSum{name: "go.mod", sum: sum})
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// checkGoEntry applies the rules of a module zip that the go command checks on each name. It checks the prefix
// before it hashes a download (downloadZip in cmd/go/internal/modfetch/fetch.go) and the rest when it unpacks the
// zip (CheckZip in golang.org/x/mod/zip). A zip that breaks a later rule can still match its go.sum line; mirror
// refuses it anyway, because no go command can use it.
func checkGoEntry(e Entry, prefix string) error {
	name, ok := strings.CutPrefix(e.Name, prefix)
	if !ok {
		return &RuleError{Rule: RuleGoPrefix, Name: e.Name}
	}
	if strings.IndexFunc(name, badGoFileChar) != -1 {
		return &RuleError{Rule: RuleGoFileName, Name: e.Name}
	}
	if e.Dir {
		return nil
	}
	base := name[strings.LastIndexByte(name, '/')+1:]
	if strings.EqualFold(base, "go.mod") && name != "go.mod" {
		return &RuleError{Rule: RuleGoMod, Name: e.Name}
	}
	if (name == "go.mod" || name == "LICENSE") && e.Size > goMaxRootDoc {
		return &LimitError{Limit: LimitEntrySize, Max: goMaxRootDoc, Name: e.Name}
	}
	return nil
}

// badGoFileChar reports a character that a file path in a module zip must not hold: the opposite of fileNameOK in
// golang.org/x/mod/module (module.go, used by CheckFilePath). That rule allows ASCII letters and digits, the
// space, and the punctuation !#$%&()+,-.=@[]^_{}~, and outside ASCII only letters (unicode.IsLetter). The slash
// separates the elements, which the name rules checked.
func badGoFileChar(r rune) bool {
	if r == '/' {
		return false
	}
	if r < utf8.RuneSelf {
		return !('0' <= r && r <= '9' || 'A' <= r && r <= 'Z' || 'a' <= r && r <= 'z' ||
			strings.ContainsRune("!#$%&()+,-.=@[]^_{}~ ", r))
	}
	return !unicode.IsLetter(r)
}

// hash1 is dirhash Hash1 over files. It sorts files by name in byte order, as the go command does, and refuses a
// name with a newline, which would make two lists hash alike; the name rules already refuse every control
// character, so this guards hash1 itself.
func hash1(files []fileSum) (string, error) {
	slices.SortFunc(files, func(a, b fileSum) int { return strings.Compare(a.name, b.name) })
	h := sha256.New()
	for _, f := range files {
		if strings.Contains(f.name, "\n") {
			return "", &RuleError{Rule: RuleNameControl, Name: f.name}
		}
		writeLine(h, f)
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

// writeLine writes "<hex sum>  <name>\n". A hash.Hash never returns an error from Write.
func writeLine(h hash.Hash, f fileSum) {
	_, _ = fmt.Fprintf(h, "%x  %s\n", f.sum, f.name)
}
