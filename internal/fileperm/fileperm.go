// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package fileperm checks that a private file, such as a key file, the database file, or a secret file, or a private
// folder is open to the user mirror runs as only, and creates such files and folders. On Linux and macOS it reads the
// file mode and the owner; on Windows it reads the owner and the access control list (decision 0025).
//
// Check and Create work on one open handle, so a file cannot be swapped between the check and the read.
package fileperm

import (
	"errors"
	"io/fs"
)

// ErrNotPrivate means that another account can read or change the file, or that it belongs to another account.
// Every *Error matches it with errors.Is.
var ErrNotPrivate = errors.New("the file is open to other users")

// Error is a refusal by Check. Its text says what Check found and names no path.
type Error struct {
	// Owner is true when the file belongs to another account, and false when another account has rights on it.
	Owner  bool
	detail string
}

func (e *Error) Error() string {
	if e.detail == "" {
		return ErrNotPrivate.Error()
	}
	return e.detail
}

// Is makes errors.Is(err, ErrNotPrivate) true for every refusal.
func (e *Error) Is(target error) bool { return target == ErrNotPrivate }

// pathless drops the path from an error of the os package, so that a message does not show where a key is kept.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
