// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !windows

package service

import (
	"context"
	"io/fs"
	"syscall"
	"testing"
)

func TestFillFailureDiskFull(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter}
	if got := r.fillFailure(context.Background(), &fs.PathError{Op: "write", Err: syscall.ENOSPC}); got.fail == nil ||
		got.fail.code != codeStorageFull {
		t.Errorf("fillFailure = %+v", got.fail)
	}
}
