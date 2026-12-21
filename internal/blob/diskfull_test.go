// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !windows

package blob

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"testing"
)

func TestDiskFull(t *testing.T) {
	if DiskFull(errors.New("other")) || DiskFull(nil) || DiskFull(syscall.EIO) {
		t.Error("an error that is no full disk")
	}
	err := &fs.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC}
	if !DiskFull(fmt.Errorf("fill: %w", err)) {
		t.Error("ENOSPC is a full disk")
	}
}

// errFullDisk is the error of a write on a full disk on this system.
var errFullDisk error = &fs.PathError{Op: "sync", Path: "x", Err: syscall.ENOSPC}
