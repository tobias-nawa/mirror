// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !windows

package service

import (
	"context"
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

func TestFillFailureDiskFull(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter}
	if got := r.fillFailure(context.Background(), &fs.PathError{Op: "write", Err: syscall.ENOSPC}); got.fail == nil ||
		got.fail.code != codeStorageFull {
		t.Errorf("fillFailure = %+v", got.fail)
	}
}
