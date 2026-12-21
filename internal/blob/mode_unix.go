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

// links returns the number of names of an open file.
func links(f *os.File) (uint64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("%w: no link count", ErrLayout)
	}
	return uint64(st.Nlink), nil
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

// keyOpenFlags keeps the open of a key file from waiting when the name was swapped for a FIFO after the check.
const keyOpenFlags = syscall.O_NONBLOCK
