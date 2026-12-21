// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"golang.org/x/sys/windows"
)

func TestDiskFull(t *testing.T) {
	if DiskFull(errors.New("other")) || DiskFull(nil) || DiskFull(windows.ERROR_ACCESS_DENIED) {
		t.Error("an error that is no full disk")
	}
	for _, code := range []error{windows.ERROR_DISK_FULL, windows.ERROR_HANDLE_DISK_FULL} {
		err := &fs.PathError{Op: "write", Path: "x", Err: code}
		if !DiskFull(fmt.Errorf("fill: %w", err)) {
			t.Errorf("%v is a full disk", code)
		}
	}
}

// errFullDisk is the error of a write on a full disk on this system.
var errFullDisk error = &fs.PathError{Op: "sync", Path: "x", Err: windows.ERROR_DISK_FULL}
