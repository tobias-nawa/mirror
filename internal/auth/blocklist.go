// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	_ "embed"
	"strings"
)

// commonPasswords is the list of common and leaked passwords of decision 0070: one entry per line, lowercase,
// sorted by byte, without duplicates, each line ending in LF. It holds only entries of 15 to 128 characters, because
// checkPassword refuses every other length before it looks here.
//
//go:embed common-passwords.txt
var commonPasswords string

// commonListSHA256 pins the list. A test fails when the file changes and this value does not; a new value
// needs a new decision record.
const commonListSHA256 = "d89fb4b85317f06aa3c4eaf2c090e77709be9f594967c684011f71cb9679a0d8"

// foldCase is the one case rule of the password checks: Go strings.ToLower, the mapping the list was generated with
// (decision 0070). Both the user name rule and the list rule compare folded strings.
func foldCase(s string) string {
	return strings.ToLower(s)
}

// onCommonList reports whether a folded password is an entry of the list. NIST SP 800-63B-4, section 3.1.1.2,
// requires the whole password to be compared, never a part of it.
func onCommonList(folded string) bool {
	return inSortedLines(commonPasswords, folded)
}

// inSortedLines reports whether key is a line of data, which holds lines sorted by byte, each ending in LF. It
// searches the embedded text in place, so the list costs no memory beyond the binary and nothing at start.
func inSortedLines(data, key string) bool {
	// lo and hi are always at the start of a line; the lines in [lo, hi) are the ones left to compare.
	lo, hi := 0, len(data)
	for lo < hi {
		mid := lo + (hi-lo)/2
		start := lo + strings.LastIndexByte(data[lo:mid], '\n') + 1
		end := strings.IndexByte(data[start:hi], '\n')
		next := start + end + 1
		if end < 0 {
			// The last line has no LF; the list test refuses such a file, and this keeps the search in bounds.
			end, next = hi-start, hi
		}
		switch c := strings.Compare(key, data[start:start+end]); {
		case c == 0:
			return true
		case c < 0:
			hi = start
		default:
			lo = next
		}
	}
	return false
}
