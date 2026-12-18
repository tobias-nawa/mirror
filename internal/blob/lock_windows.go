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

// errSharingViolation is ERROR_SHARING_VIOLATION, which CreateFile returns while another handle denies sharing
// (https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-).
const errSharingViolation syscall.Errno = 32

// lockMarker opens the version marker with a share mode of 0: while the handle is open, every other open of the file
// fails, in this process and in any other. Windows closes the handle when the process ends, so a crash leaves no
// stale lock. os.Root has no share mode, so this one open goes by path. FILE_FLAG_OPEN_REPARSE_POINT keeps it from
// following a link, and checkMarkerFile refuses anything but a regular file inside the root.
func lockMarker(root *os.Root, dir string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(filepath.Join(dir, markerName))
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", markerName, err)
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		if errors.Is(err, errSharingViolation) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("open %s: %w", markerName, err)
	}
	f := os.NewFile(uintptr(h), markerName)
	if err := checkMarkerFile(root, f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
