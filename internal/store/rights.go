// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// ErrFileRights means that someone other than the user mirror runs as can read or change the key file or the
// database file, or that it belongs to another user. On Windows, SYSTEM and Administrators may also have access.
var ErrFileRights = fileperm.ErrNotPrivate

// openPrivate opens a file that must be a regular file that only the user mirror runs as can read or change. what
// names the kind of file in errors, such as "key file"; errors name the file, not its full path. On success the
// caller closes the file.
func openPrivate(what, path string) (*os.File, fs.FileInfo, error) {
	name := filepath.Base(path)
	link, err := os.Lstat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: %w", what, name, pathless(err))
	}
	switch {
	case link.Mode()&fs.ModeSymlink != 0:
		// A link can point to a file whose rights are checked here and be changed to point elsewhere later.
		return nil, nil, fmt.Errorf("%s %s is a symbolic link; configure the path of the file itself", what, name)
	case !link.Mode().IsRegular():
		// Checked before the open: an open of a FIFO for reading waits for a writer.
		return nil, nil, fmt.Errorf("%s %s is not a regular file", what, name)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: %w", what, name, pathless(err))
	}
	info, err := f.Stat()
	switch {
	case err != nil:
		err = fmt.Errorf("%s %s: %w", what, name, pathless(err))
	case !os.SameFile(link, info):
		err = fmt.Errorf("%s %s was replaced while it was read; start again", what, name)
	default:
		err = checkRights(what, name, f)
	}
	if err != nil {
		return nil, nil, errors.Join(err, f.Close())
	}
	return f, info, nil
}

// checkRights refuses a file that another user can read or change or that belongs to another user: on Linux and
// macOS mode 0600 and 0400 of the user mirror runs as pass (concept 03, "Database file"), and on Windows the owner and
// the access list name only that user, SYSTEM, and Administrators (decision 0025).
func checkRights(what, name string, f *os.File) error {
	if err := fileperm.Check(f); err != nil {
		return fmt.Errorf("%s %s: %w", what, name, err)
	}
	return nil
}

// pathless drops the path from an error of the os package, so that a message does not show where the key or the
// database is kept. errors.Is still sees the cause, such as fs.ErrNotExist.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
