// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Pos is a position in the config file. Line and Column count from 1, and Column counts characters, not bytes. The
// zero Pos stands for the whole file.
type Pos struct {
	Line   int
	Column int
}

// Error is one finding in a config file: where it is and what is wrong.
type Error struct {
	File string
	Pos
	Msg string
}

// Error formats the finding as file:line:column: message, the form that docs/concepts/07-configuration.md shows.
func (e *Error) Error() string {
	if e.Line == 0 {
		return fmt.Sprintf("%s: %s", e.File, e.Msg)
	}
	return fmt.Sprintf("%s:%d:%d: %s", e.File, e.Line, e.Column, e.Msg)
}

// ErrorList holds the findings of one check in the order they were found, one line each.
type ErrorList []*Error

// Error returns every finding, one per line.
func (l ErrorList) Error() string {
	lines := make([]string, len(l))
	for i, e := range l {
		lines[i] = e.Error()
	}
	return strings.Join(lines, "\n")
}

// msgStopped starts the finding that ends a list at maxErrors.
const msgStopped = "stopped after "

// Sort orders the findings by line and column, so the operator reads them top to bottom. Findings for the whole file
// come first. The finding that says the check stopped after maxErrors stays last. Findings at the same place keep
// their order.
func (l ErrorList) Sort() {
	body := l
	if n := len(body); n > 0 && strings.HasPrefix(body[n-1].Msg, msgStopped) {
		body = body[:n-1]
	}
	slices.SortStableFunc(body, func(a, b *Error) int {
		return cmp.Or(cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column))
	})
}

// errOrNil returns the list sorted as an error, or nil when it is empty: a nil ErrorList in an error is not a nil
// error.
func (l ErrorList) errOrNil() error {
	if len(l) == 0 {
		return nil
	}
	l.Sort()
	return l
}
