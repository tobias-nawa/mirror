// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package blob

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// checkMode refuses an entry that grants any right to group or others, or that belongs to another user (rule 9 of
// docs/concepts/09-storage-and-cache.md).
func checkMode(root *os.Root, name string) error {
	fi, err := root.Lstat(name)
	if err != nil {
		return fmt.Errorf("check %s: %w", name, err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o, want no rights for group and others; run chmod go-rwx on it",
			ErrPermissions, name, perm)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("check %s: no owner information", name)
	}
	if uid := os.Geteuid(); int64(st.Uid) != int64(uid) {
		return fmt.Errorf("%w: %s belongs to user %d, mirror runs as user %d", ErrPermissions, name, st.Uid, uid)
	}
	return nil
}

// syncDir syncs a folder, so a rename or a new entry in it survives a power loss. Some file systems refuse fsync on
// a folder; the rename is then as durable as the file system makes it.
func syncDir(root *os.Root, name string) error {
	f, err := root.Open(name)
	if err != nil {
		return fmt.Errorf("open %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	err = f.Sync()
	if err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return fmt.Errorf("sync %s: %w", name, err)
	}
	return nil
}
