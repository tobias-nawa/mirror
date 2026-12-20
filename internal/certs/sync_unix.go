// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package certs

import "os"

// syncDir flushes the folder entry of a renamed file to disk, so the new name survives a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	return err
}
