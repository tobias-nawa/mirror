// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package store

import "syscall"

// openFlags makes an open of a FIFO return at once instead of waiting for a writer, in case one takes the place of
// the file between the check of the path and the open.
const openFlags = syscall.O_NONBLOCK
