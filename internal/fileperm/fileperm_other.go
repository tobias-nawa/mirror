// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix && !windows

package fileperm

import (
	"errors"
	"os"
)

// Check refuses every file on a system that has neither Unix file modes nor Windows access lists: mirror cannot
// tell who can read it.
func Check(_ *os.File) error {
	return errors.New("file rights cannot be checked on this system")
}

// Create creates a new file for reading and writing. It fails with fs.ErrExist when the name exists.
func Create(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}
