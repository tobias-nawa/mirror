// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package store

// The parts of the store that differ between Unix and Windows.

import (
	"errors"
	"os"
	"syscall"
)

// syncDir syncs a folder, so that a file created in it survives a power failure: on Linux a file's sync does not
// cover its entry in the folder (https://man7.org/linux/man-pages/man2/fsync.2.html).
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return pathless(err)
	}
	return errors.Join(pathless(d.Sync()), d.Close())
}

// openFlags makes an open of a FIFO return at once instead of waiting for a writer, in case one takes the place of
// the file between the check of the path and the open.
const openFlags = syscall.O_NONBLOCK
