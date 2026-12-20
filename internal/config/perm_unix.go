// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package config

import "syscall"

// openFlags makes the open of a FIFO return at once instead of waiting for a writer.
const openFlags = syscall.O_NONBLOCK

// The findings for a private file that fileperm refuses (docs/concepts/07-configuration.md, Secrets).
const (
	msgOpen  = "the group or others have access to the file. Run chmod 600 on it."
	msgOwner = "the file belongs to another user. Give it to the service user, and run the check as that user, " +
		"for example sudo -u mirror mirror config check."
	msgUnchecked = "the owner of the file cannot be read. Name a file on a local file system."
)
