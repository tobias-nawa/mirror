// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package store

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// openFlags makes an open of a FIFO return at once instead of waiting for a writer, in case one takes the place of
// the file between the check of the path and the open.
const openFlags = syscall.O_NONBLOCK

// checkRights refuses a file that belongs to another user or that gives any right to the group or to others. Mode
// 0600 and 0400 pass (concept 03, "Database file").
func checkRights(what, name string, info fs.FileInfo) error {
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s %s has mode %04o: %w; run chmod 600 on it", what, name, perm, ErrFileRights)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s %s: cannot read its owner", what, name)
	}
	if uid := os.Geteuid(); uid < 0 || uint64(st.Uid) != uint64(uid) {
		return fmt.Errorf("%s %s belongs to user %d, not to user %d that mirror runs as: %w",
			what, name, st.Uid, uid, ErrFileRights)
	}
	return nil
}
