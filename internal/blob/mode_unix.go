// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package blob

import (
	"errors"
	"fmt"
	"io/fs"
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
	if err := checkOwner(fi); err != nil {
		return fmt.Errorf("check %s: %w", name, err)
	}
	return nil
}

// checkFile runs the checks of checkMode on a stored file and refuses a second link to it. A hard link from a folder
// outside the storage folder lets whoever owns that folder's entry change the blob.
func checkFile(fi fs.FileInfo) error {
	if err := checkOwner(fi); err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return fmt.Errorf("%w: file has more than one link", ErrLayout)
	}
	return nil
}

func checkOwner(fi fs.FileInfo) error {
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: mode %04o grants rights to group or others; run chmod go-rwx on it",
			ErrPermissions, perm)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: no owner information", ErrPermissions)
	}
	if uid := os.Geteuid(); int64(st.Uid) != int64(uid) {
		return fmt.Errorf("%w: owner is user %d, mirror runs as user %d", ErrPermissions, st.Uid, uid)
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
