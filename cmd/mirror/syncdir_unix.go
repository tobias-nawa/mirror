// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"errors"
	"os"
)

// syncFolder syncs a folder, so that a file renamed into it survives a power failure: on Linux a file's sync does
// not cover its entry in the folder (https://man7.org/linux/man-pages/man2/fsync.2.html).
func syncFolder(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return pathless(err)
	}
	return errors.Join(pathless(d.Sync()), d.Close())
}
