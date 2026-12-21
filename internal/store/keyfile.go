// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/tobias-nawa/mirror/internal/fileperm"
	"github.com/tobias-nawa/mirror/internal/store/privatefile"
	"modernc.org/sqlite/vfs/xts"
)

// ErrFileRights means that someone other than the user mirror runs as can read or change the key file or the
// database file, or that it belongs to another user. On Windows, SYSTEM and Administrators may also have access.
var ErrFileRights = fileperm.ErrNotPrivate

// CreateKey writes a new key file of random bytes for a new database, which only the user mirror runs as can read.
// It refuses a name that exists, also as a link, so it never replaces a key. Errors name the file, not its full
// path.
func CreateKey(keyFile string) error {
	name := filepath.Base(keyFile)
	key := make([]byte, xts.KeySize)
	defer clear(key)
	// crypto/rand.Read never returns an error (https://pkg.go.dev/crypto/rand#Read).
	_, _ = rand.Read(key)
	f, err := fileperm.Create(keyFile)
	if err != nil {
		return fmt.Errorf("create key file %s: %w", name, privatefile.Pathless(err))
	}
	_, err = f.Write(key)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return errors.Join(fmt.Errorf("write key file %s: %w", name, privatefile.Pathless(err)), os.Remove(keyFile))
	}
	return nil
}

// readKey reads the key of the database: a regular file of exactly xts.KeySize bytes that only the user mirror runs
// as can read. Errors name the file, not its full path.
func readKey(keyFile string) ([]byte, error) {
	f, info, err := privatefile.Open("key file", keyFile)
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
