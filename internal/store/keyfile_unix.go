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

// checkKeyFileRights refuses a key file that belongs to another user or that gives any right to the group or to
// others. Mode 0600 and 0400 pass (concept 03, "Database file").
func checkKeyFileRights(name string, info fs.FileInfo) error {
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("key file %s has mode %04o: %w; run chmod 600 on it", name, perm, ErrKeyFileRights)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("key file %s: cannot read its owner", name)
	}
	if uid := os.Geteuid(); int(st.Uid) != uid {
		return fmt.Errorf("key file %s belongs to user %d, not to user %d that mirror runs as: %w",
			name, st.Uid, uid, ErrKeyFileRights)
	}
	return nil
}
