// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// isTerminal reports whether f is a terminal: only a terminal has termios settings. /dev/null is a character
// device as well, so the mode of the file does not tell (tty(4), TIOCGETA).
func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	return err == nil
}
