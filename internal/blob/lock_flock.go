// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly || illumos

package blob

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lockMarker opens the version marker through the root and takes an exclusive flock on it. The kernel drops the lock
// when the process ends, so a crash leaves no stale lock. A second open file of the same process conflicts as well,
// because flock locks belong to the open file, not to the process (flock(2)).
func lockMarker(root *os.Root, _ string) (*os.File, error) {
	f, err := root.OpenFile(markerName, os.O_RDWR|os.O_CREATE, fileMode)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", markerName, err)
	}
	li, err := root.Lstat(markerName)
	if err == nil {
		err = checkMarkerFile(li, f)
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("check %s: %w", markerName, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("lock %s: %w", markerName, err)
	}
	return f, nil
}
