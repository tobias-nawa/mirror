// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix && !windows

package blob

import (
	"errors"
	"os"
)

// links refuses every file: this system reports no link count, and a second link could change a blob.
func links(_ *os.File) (uint64, error) {
	return 0, errors.New("the link count of a file cannot be read on this system")
}

// syncDir does nothing here; every read checks the hash of a blob, so a lost rename costs one download.
func syncDir(_ *os.Root, _ string) error {
	return nil
}

// keyOpenFlags is empty on the other systems.
const keyOpenFlags = 0
