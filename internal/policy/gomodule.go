// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"strings"
)

var errGoPath = errors.New("a Go module path has elements of ASCII letters, digits, and - . _ ~, joined by /, " +
	"and starts with a domain name")

// windowsReserved are the names that the Go reference forbids as the part of a path element before its first dot,
// in any case (https://go.dev/ref/mod#go-mod-file-ident, "CON, com1, NuL, and so on").
var windowsReserved = []string{
	"CON", "PRN", "AUX", "NUL",
	"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
	"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}

// NormalizeGo keeps a module path as it is and refuses a path that the go command never downloads, with the rules
// of https://go.dev/ref/mod#go-mod-file-ident that the adapter of internal/ecosystem/gomod applies to a request:
// elements of ASCII letters, digits, "-", ".", "_", and "~", none empty, none that starts or ends with a dot, none
// that is a reserved file name on Windows, and a first element that is a lower-case domain name with a dot. Paths
// are case-sensitive: the module proxy protocol encodes an upper-case letter as "!" and the lower-case letter
// (https://go.dev/ref/mod#goproxy-protocol), so an entry is written decoded, and a "!" is refused. The major
// version suffix is not checked, so a name prefix such as "gopkg.in/yaml*" stays possible.
func NormalizeGo(name string) (string, error) {
	elems := strings.Split(name, "/")
	for _, e := range elems {
		if !goElem(e) {
			return "", errGoPath
		}
	}
	first := elems[0]
	if first[0] == '-' || !strings.Contains(first, ".") {
		return "", errGoPath
	}
	for i := 0; i < len(first); i++ {
		if c := first[i]; !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '-') {
			return "", errGoPath
		}
	}
	return name, nil
}

// goElem checks one element of a module path.
func goElem(e string) bool {
	if e == "" || e[0] == '.' || e[len(e)-1] == '.' {
		return false
	}
	if strings.ContainsFunc(e, func(r rune) bool { return !goPathChar(r) }) {
		return false
	}
	short, _, _ := strings.Cut(e, ".")
	for _, bad := range windowsReserved {
		if strings.EqualFold(short, bad) {
			return false
		}
	}
	// A Windows short name is a tilde and digits at the end of the part before the first dot.
	i := strings.LastIndexByte(short, '~')
	return i < 0 || i == len(short)-1 || strings.Trim(short[i+1:], "0123456789") != ""
}

func goPathChar(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || strings.ContainsRune("-._~", r)
}
