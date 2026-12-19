// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly || illumos || windows)

package blob

import (
	"fmt"
	"os"
	"runtime"
)

// lockMarker refuses to start on a system where this package has no lock: without one, two processes could write
// the same folder.
func lockMarker(_ *os.Root, _ string) (*os.File, error) {
	return nil, fmt.Errorf("%w: no file lock for %s", ErrLocked, runtime.GOOS)
}
