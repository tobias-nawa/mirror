// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package releasefiles

import "syscall"

// openFlags open a file of a folder without following a link and without waiting for the writer of a named pipe
// (open(2)).
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
