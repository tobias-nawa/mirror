// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tobias-nawa/mirror/internal/fileperm"
	"modernc.org/sqlite/vfs/xts"
)

// CreateKeyFile writes a new random database key to path, a file that only the user mirror runs as can read. It
// refuses a path that exists, so a key that opens a database is never overwritten.
func CreateKeyFile(path string) error {
	key := make([]byte, xts.KeySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("make a database key: %w", err)
	}
	f, err := fileperm.Create(path)
	if err != nil {
		return fmt.Errorf("create key file %s: %w", filepath.Base(path), pathless(err))
	}
	_, werr := f.Write(key)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		// A key file of the wrong size is refused at the start anyway; removing it lets the next try begin again.
		return fmt.Errorf("write key file %s: %w", filepath.Base(path), errors.Join(pathless(err), os.Remove(path)))
	}
	return nil
}
