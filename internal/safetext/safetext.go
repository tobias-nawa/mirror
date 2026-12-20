// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package safetext holds the rules for text that the audit log takes. The audit log and the config check use the
// same rules, so a text that `mirror config check` passes cannot stop the start when it is written to the audit log.
package safetext

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxReason is the most bytes of a reason that the audit log takes. It matches the check of table audit_log.
const MaxReason = 4096

// The reasons Check refuses a text.
var (
	ErrTooLong = errors.New("the text is too long")
	ErrNotUTF8 = errors.New("the text is not UTF-8")
	ErrToken   = errors.New("the text holds a token")
	ErrControl = errors.New("the text has a control character")
)

// tokenPrefixes start every token of mirror (docs/concepts/05-roles-and-auth.md, "Tokens"). Text with one of them
// is refused in any field, also in another case, so that a token pasted into a reason or a setting never lands in
// the audit log.
var tokenPrefixes = []string{"mirror_pull_", "mirror_api_"}

// Check refuses text that has more than limit bytes, is not UTF-8, holds a token, or has a control or format
// character. A terminal or an export shows the text as written, so it must not move the cursor, start a new line,
// hide a character, or show its text in another order.
func Check(s string, limit int) error {
	if len(s) > limit {
		return ErrTooLong
	}
	if !utf8.ValidString(s) {
		return ErrNotUTF8
	}
	// The token check comes first and skips the characters that the next check refuses, so a token split by a
	// zero-width space is still named as a token.
	if holdsToken(s) {
		return ErrToken
	}
	if strings.ContainsFunc(s, IsControl) {
		return ErrControl
	}
	return nil
}

func holdsToken(s string) bool {
	plain := strings.ToLower(strings.Map(func(r rune) rune {
		if IsControl(r) {
			return -1
		}
		return r
	}, s))
	for _, p := range tokenPrefixes {
		if strings.Contains(plain, p) {
			return true
		}
	}
	return false
}

// IsControl reports a control character, a line or paragraph separator, or a format character: the zero-width
// characters, the byte order mark, and the marks that change the direction of text
// (https://www.unicode.org/reports/tr9/#Explicit_Directional_Embeddings).
func IsControl(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}
