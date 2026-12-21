// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// statVolume reads GetDiskFreeSpaceExW of dir. The free bytes are those available to the caller, which respects
// disk quotas (https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getdiskfreespaceexw).
func statVolume(dir string) (Volume, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return Volume{}, fmt.Errorf("read the size of the storage volume: %w", err)
	}
	var free, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree); err != nil {
		return Volume{}, fmt.Errorf("read the size of the storage volume: %w", err)
	}
	return Volume{Size: clampBytes(total), Free: clampBytes(free)}, nil
}
