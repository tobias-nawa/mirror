// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// isTerminal reports whether f is a console: only a console handle has a console mode. NUL is a character device
// as well, so the file type does not tell (GetConsoleMode).
func isTerminal(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}
