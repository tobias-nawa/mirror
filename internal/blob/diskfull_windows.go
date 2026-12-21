// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"errors"

	"golang.org/x/sys/windows"
)

// DiskFull reports an error of a full disk, which a request gets as storage-full. Windows reports it as
// ERROR_DISK_FULL or ERROR_HANDLE_DISK_FULL
// (https://learn.microsoft.com/windows/win32/debug/system-error-codes--0-499-).
func DiskFull(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL)
}
