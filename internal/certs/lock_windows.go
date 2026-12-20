// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"errors"
	"os"
	"syscall"
)

// errSharingViolation is ERROR_SHARING_VIOLATION, which the syscall package does not name
// (https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-).
const errSharingViolation syscall.Errno = 32

// tryLock returns the open lock file when it got the lock, and nil when another start holds it. A file opened with
// share mode 0 cannot be opened again until it is closed, by this process or any other.
func tryLock(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if errors.Is(err, errSharingViolation) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
