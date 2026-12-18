// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package config

import (
	"io/fs"
	"os"
	"syscall"
)

// openFlags makes the open of a FIFO return at once instead of waiting for a writer.
const openFlags = syscall.O_NONBLOCK

// privateMode refuses a file that the group or others can read or write, and a file of another user: only the
// service user may hold a secret or a private key (docs/concepts/07-configuration.md, Secrets).
func privateMode(info fs.FileInfo) string {
	if info.Mode().Perm()&0o077 != 0 {
		return "the group or others have access to the file. Run chmod 600 on it."
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "the owner of the file cannot be read. Name a file on a local file system."
	}
	if euid := os.Geteuid(); euid < 0 || uint64(st.Uid) != uint64(euid) {
		return "the file belongs to another user. Give it to the service user, and run the check as that user, " +
			"for example sudo -u mirror mirror config check."
	}
	return ""
}
