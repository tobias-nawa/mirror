// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"modernc.org/sqlite/vfs/xts"
)

// readKey reads the key of the database: a regular file of exactly xts.KeySize bytes that only the user mirror runs
// as can read. Errors name the file, not its full path.
func readKey(keyFile string) ([]byte, error) {
	f, info, err := openPrivate("key file", keyFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	name := filepath.Base(keyFile)
	if info.Size() != xts.KeySize {
		return nil, fmt.Errorf("key file %s has %d bytes; a key has %d", name, info.Size(), xts.KeySize)
	}
	// One byte more than the key, so that a file that grew after the check is refused too.
	key := make([]byte, xts.KeySize+1)
	n, err := io.ReadFull(f, key)
	if n != xts.KeySize || !errors.Is(err, io.ErrUnexpectedEOF) {
		clear(key)
		return nil, fmt.Errorf("key file %s changed while it was read; start again", name)
	}
	return key[:xts.KeySize], nil
}
