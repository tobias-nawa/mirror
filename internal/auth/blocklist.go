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
const commonListSHA256 = "d59e1377d672c3a2e851b0fd1e61e67a48ef14f2bdb362772f5e67bd423f1ee2"

// isCommonPassword reports whether the whole password, in lower case, is an entry of the list. NIST SP 800-63B-4,
// section 3.1.1.2, requires the whole password to be compared, never a part of it.
func isCommonPassword(pw string) bool {
	return inSortedLines(commonPasswords, strings.ToLower(pw))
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
