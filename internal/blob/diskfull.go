// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !windows

package blob

import (
	"errors"
	"syscall"
)

// DiskFull reports an error of a full disk, which a request gets as storage-full.
func DiskFull(err error) bool { return errors.Is(err, syscall.ENOSPC) }
