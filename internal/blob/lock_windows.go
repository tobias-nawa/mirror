// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// errSharingViolation is ERROR_SHARING_VIOLATION, which an open returns while another handle denies sharing
// (https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-).
const errSharingViolation syscall.Errno = 32

// lockMarker holds the version marker open with a share mode of 0: while the handle is open, every other open of
// the file fails, in this process and in any other, even one that only reads its attributes. Windows closes the
// handle when the process ends, so a crash leaves no stale lock.
//
// os.Root has no share mode, so the locking open goes by path. The steps tie it to the folder of the root:
//  1. Create the marker through the root if it is missing.
//  2. Lstat it through the root. After the lock, no stat through the root is possible.
//  3. Open it by path with share mode 0. FILE_FLAG_OPEN_REPARSE_POINT keeps the open from following a link.
//  4. Compare the file of the handle with the file of step 2 (os.SameFile: volume and file index). A rename or a
//     removal of the marker needs DELETE access, which share mode 0 refuses, so the name cannot change after step 4.
//
// A second process fails in step 1 or 2 with a sharing violation, or in step 3 if it got there first.
func lockMarker(root *os.Root, dir string) (*os.File, error) {
	f, err := root.OpenFile(markerName, os.O_RDWR|os.O_CREATE, fileMode)
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		return nil, lockErr(err)
	}
	li, err := root.Lstat(markerName)
	if err != nil {
		return nil, lockErr(err)
	}
	name, err := syscall.UTF16PtrFromString(filepath.Join(dir, markerName))
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", markerName, err)
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, lockErr(err)
	}
	f = os.NewFile(uintptr(h), markerName)
	if err := checkMarkerFile(li, f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// lockErr reports a sharing violation as ErrLocked.
func lockErr(err error) error {
	if errors.Is(err, errSharingViolation) {
		return ErrLocked
	}
	return fmt.Errorf("open %s: %w", markerName, err)
}
