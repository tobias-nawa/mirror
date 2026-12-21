// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package packages

import (
	"slices"
	"strings"
)

// The order of versions by name: runs of digits compare as numbers and the rest byte by byte, so 1.10.0 comes
// after 1.9.0. It is an order for reading a list, not the order of a package type: the policy never uses it.

// naturalKey returns a text whose byte order is the natural order of v: each run of digits without its leading
// zeros, preceded by its length in two digits.
func naturalKey(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); {
		if !isDigit(v[i]) {
			b.WriteByte(v[i])
			i++
			continue
		}
		j := i
		for j < len(v) && isDigit(v[j]) {
			j++
		}
		run := strings.TrimLeft(v[i:j], "0")
		// Three digits hold the length of any run: a version has at most 256 bytes (the schema of the store).
		n := min(len(run), 999)
		// A space, the lowest byte a cursor takes, marks the run, so "1.2" sorts before "1.2a".
		b.WriteByte(' ')
		b.WriteByte(byte('0' + n/100))
		b.WriteByte(byte('0' + n/10%10))
		b.WriteByte(byte('0' + n%10))
		b.WriteString(run)
		i = j
	}
	return b.String()
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// sortNatural sorts versions by the natural order of their exact keys.
func sortNatural(vs []version) {
	slices.SortStableFunc(vs, func(a, b version) int {
		return strings.Compare(naturalKey(a.key), naturalKey(b.key))
	})
}
