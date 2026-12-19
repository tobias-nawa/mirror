// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"fmt"
	"os"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// checkMode opens a folder of the root and checks its rights on the open handle, including on Windows that new files
// in it inherit only private entries. The callers checked with Lstat that name is a folder, so the open does not wait
// on a FIFO.
// label names the folder in errors.
func checkMode(root *os.Root, name, label string) error {
	f, err := root.Open(name)
	if err != nil {
		return fmt.Errorf("check %s: %w", label, err)
	}
	defer func() { _ = f.Close() }()
	if err := fileperm.CheckDir(f); err != nil {
		return fmt.Errorf("check %s: %w: %w", label, ErrPermissions, err)
	}
	return nil
}

// checkHandle refuses an open file or folder that another account can read or change, or that belongs to another
// account (rule 9 of docs/concepts/09-storage-and-cache.md): mode bits on Linux and macOS, the owner and the access
// list on Windows (decision 0025).
func checkHandle(name string, f *os.File) error {
	if err := fileperm.Check(f); err != nil {
		return fmt.Errorf("check %s: %w: %w", name, ErrPermissions, err)
	}
	return nil
}

// checkFile runs the checks of checkHandle on a stored file and refuses a second link to it. A hard link from a folder
// outside the storage folder lets whoever owns that folder's entry change the blob.
func checkFile(f *os.File) error {
	if err := fileperm.Check(f); err != nil {
		return fmt.Errorf("%w: %w", ErrPermissions, err)
	}
	n, err := links(f)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: file has more than one link", ErrLayout)
	}
	return nil
}
