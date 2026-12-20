// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"fmt"
	"time"
)

// Limit names, the values of LimitError.Limit.
const (
	LimitEntries   = "entries"
	LimitEntrySize = "entry-size"
	LimitTotalSize = "total-size"
	LimitInputSize = "input-size"
	LimitTime      = "time"
)

// Rule names, the values of RuleError.Rule.
const (
	RuleNameEmpty     = "name-empty"
	RuleNameEncoding  = "name-encoding"
	RuleNameControl   = "name-control"
	RuleNameBackslash = "name-backslash"
	RuleNameAbsolute  = "name-absolute"
	RuleNameDrive     = "name-drive"
	RuleNameDotDot    = "name-dot-dot"
	RuleNameNotClean  = "name-not-clean"
	// Windows rules: reserved characters, a trailing dot or space, and device names.
	RuleNameReservedChar = "name-reserved-char"
	RuleNameTrailing     = "name-trailing-dot-space"
	RuleNameReserved     = "name-reserved"
	// Characters that hide text or that Unicode normalization changes.
	RuleNameFormatChar    = "name-format-char"
	RuleNameNormalization = "name-normalization"
	RuleDuplicate         = "duplicate"
	RuleLocalHeader       = "local-header"
	RuleNonRegular        = "non-regular"
	RuleSparse            = "sparse"
	RuleDirContent        = "dir-content"
	RuleEncrypted         = "encrypted"
	RuleMethod            = "method"
	RuleFormat            = "format"
	// Rules of a Go module zip (https://go.dev/ref/mod#zip-files): every name starts with "<module>@<version>/",
	// the rest holds only the characters of a Go file path, and a file named go.mod, in any case, is the exact
	// name go.mod in the module root.
	RuleGoPrefix   = "go-prefix"
	RuleGoFileName = "go-file-name"
	RuleGoMod      = "go-mod"
)

// LimitError reports a limit that a read reached. The read stops at the limit.
type LimitError struct {
	// Limit is one of the Limit constants.
	Limit string
	// Max is the value of the limit: a count, bytes, or for LimitTime nanoseconds.
	Max int64
	// Name is the entry that reached the limit, or empty.
	Name string
}

func (e *LimitError) Error() string {
	value := fmt.Sprintf("%d bytes", e.Max)
	switch e.Limit {
	case LimitEntries:
		value = fmt.Sprintf("%d entries", e.Max)
	case LimitTime:
		value = time.Duration(e.Max).String()
	}
	if e.Name != "" {
		return fmt.Sprintf("archive: entry %q is over the limit %s of %s", e.Name, e.Limit, value)
	}
	return fmt.Sprintf("archive: over the limit %s of %s", e.Limit, value)
}

// RuleError reports an entry or an archive that breaks a rule of this package.
type RuleError struct {
	// Rule is one of the Rule constants.
	Rule string
	// Name is the entry that breaks the rule, or empty.
	Name string
	// Err is the error of the standard library reader for RuleFormat, or nil.
	Err error
}

func (e *RuleError) Error() string {
	msg := "archive: rule " + e.Rule
	if e.Name != "" {
		msg = fmt.Sprintf("archive: entry %q breaks the rule %s", e.Name, e.Rule)
	}
	// The standard library readers return fixed messages that hold no archive content.
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *RuleError) Unwrap() error { return e.Err }
