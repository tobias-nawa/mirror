// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"golang.org/x/sys/windows"
)

func TestDiskFull(t *testing.T) {
	if diskFull(errors.New("other")) || diskFull(nil) || diskFull(windows.ERROR_ACCESS_DENIED) {
		t.Error("an error that is no full disk")
	}
	for _, code := range []error{windows.ERROR_DISK_FULL, windows.ERROR_HANDLE_DISK_FULL} {
		err := &fs.PathError{Op: "write", Path: "x", Err: code}
		if !diskFull(fmt.Errorf("fill: %w", err)) {
			t.Errorf("%v is a full disk", code)
		}
	}
}
