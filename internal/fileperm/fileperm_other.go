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

// Mkdir creates a new folder with mode 0700. It fails with fs.ErrExist when the name exists.
func Mkdir(path string) error {
	return os.Mkdir(path, 0o700)
}

// MkdirAll creates the folder path and every missing parent with mode 0700.
func MkdirAll(path string) error {
	return os.MkdirAll(path, 0o700)
}

// CheckDir refuses every folder, as Check does.
func CheckDir(f *os.File) error {
	return Check(f)
}
