// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !windows

package service

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"testing"
)

func TestDiskFull(t *testing.T) {
	if diskFull(errors.New("other")) || diskFull(nil) || diskFull(syscall.EIO) {
		t.Error("an error that is no full disk")
	}
	err := &fs.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC}
	if !diskFull(fmt.Errorf("fill: %w", err)) {
		t.Error("ENOSPC is a full disk")
	}
}
