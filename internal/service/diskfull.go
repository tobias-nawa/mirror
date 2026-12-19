// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !windows

package service

import (
	"errors"
	"syscall"
)

// diskFull reports an error of a full disk, which the request gets as storage-full.
func diskFull(err error) bool { return errors.Is(err, syscall.ENOSPC) }
