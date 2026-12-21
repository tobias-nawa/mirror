// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tobias-nawa/mirror/internal/safetext"
)

// The password limits of docs/concepts/05-roles-and-auth.md, after NIST SP 800-63B-4, sections 3.1.1.2 and 3.2.2
// (https://pages.nist.gov/800-63-4/sp800-63b.html).
const (
	// minPasswordFloor is the lowest value of auth.password_min_length: 15 characters when the password is the
	// only factor.
	minPasswordFloor = 15
	// maxPassword is the longest password mirror accepts; none is cut off.
	maxPassword = 128
)

// ErrPasswordRule means a new password breaks a rule. The message says which one; it never holds the password.
var ErrPasswordRule = errors.New("the password does not meet the rules")

// ErrInvalid means the input of a change breaks a rule: a name, a kind, a scope, a mirror, a lifetime, or the state
// of the token it is about. Nothing changed. The message says which rule; it holds no secret and may be shown.
var ErrInvalid = errors.New("the input breaks a rule")

// invalidError is an error that wraps ErrInvalid with a message of its own, so the message stays as it was written.
type invalidError struct{ msg string }

func (e *invalidError) Error() string { return e.msg }
func (e *invalidError) Unwrap() error { return ErrInvalid }

// invalidf returns an error that wraps ErrInvalid.
func invalidf(format string, args ...any) error {
	return &invalidError{msg: fmt.Sprintf(format, args...)}
}

// checkPassword applies the rules for a new password of user name: minLen to 128 characters, where one code point
// counts as one character, valid UTF-8 without control characters, not the user name, and not on the list of common
// and leaked passwords. Both comparisons take the whole password and ignore case through foldCase. Unicode is not
// normalized.
func checkPassword(pw, name string, minLen int) error {
	if !utf8.ValidString(pw) {
		return fmt.Errorf("%w: it is not valid UTF-8", ErrPasswordRule)
	}
	n := utf8.RuneCountInString(pw)
	folded := foldCase(pw)
	switch {
	case n < minLen:
		return fmt.Errorf("%w: it has %d characters and needs at least %d", ErrPasswordRule, n, minLen)
	case n > maxPassword:
		return fmt.Errorf("%w: it has %d characters and %d is the most", ErrPasswordRule, n, maxPassword)
	case strings.IndexFunc(pw, unicode.IsControl) >= 0:
		// A control character cannot be typed the same way on every device, so the account would lock out.
		return fmt.Errorf("%w: it holds a control character; use letters, digits, spaces, and symbols", ErrPasswordRule)
	case folded == foldCase(name):
		return fmt.Errorf("%w: it is the user name", ErrPasswordRule)
	case onCommonList(folded):
		// The message names the rule and never the entry, so it reveals nothing beyond the password the caller typed.
		return fmt.Errorf("%w: it is on the list of common and leaked passwords; choose another", ErrPasswordRule)
	}
	return nil
}

// maxNameLen bounds a user or token name.
const maxNameLen = 64

// checkName applies the rule for the name of a local user or a token: 1 to 64 ASCII letters, digits, and the
// characters . _ - @. A name shows up in logs, the audit log, and actor columns, so it holds nothing that a
// terminal or a log reader could take for a separator or a control sequence. It also passes the text rules of the
// audit log (safetext), which refuse the form of a token, so the entry of a new user or token never fails late.
func checkName(what, name string) error {
	if name == "" || len(name) > maxNameLen {
		return invalidf("a %s name has 1 to %d characters", what, maxNameLen)
	}
	for i := range len(name) {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte(".-_@", c) >= 0
		if !ok {
			return invalidf("%s name %q: use ASCII letters, digits, and . _ - @", what, name)
		}
	}
	// The name is not shown: it may be a token pasted by mistake.
	if err := safetext.Check(name, maxNameLen); err != nil {
		return invalidf("the %s name has the form of a token (mirror_pull_ or mirror_api_ in any case), which the "+
			"audit log refuses; choose another name", what)
	}
	return nil
}
