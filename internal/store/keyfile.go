// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/tobias-nawa/mirror/internal/fileperm"
	"modernc.org/sqlite/vfs/xts"
)

// CreateKey writes a new key file of random bytes for a new database, which only the user mirror runs as can read.
// It writes a file of a random name and links it to keyFile when it is whole, so keyFile is either missing or a
// whole key after a crash, and the link refuses a name that exists, also as a link, so it never replaces a key.
// Errors name the file, not its full path.
func CreateKey(keyFile string) error {
	name := filepath.Base(keyFile)
	key := make([]byte, xts.KeySize)
	defer clear(key)
	// crypto/rand.Read never returns an error (https://pkg.go.dev/crypto/rand#Read).
	_, _ = rand.Read(key)
	var suffix [8]byte
	_, _ = rand.Read(suffix[:])
	tmp := filepath.Join(filepath.Dir(keyFile), "."+name+"."+hex.EncodeToString(suffix[:])+".tmp")
	f, err := createKeyFile(tmp)
	if err != nil {
		return fmt.Errorf("create key file %s: %w", name, pathless(err))
	}
	defer func() { _ = os.Remove(tmp) }()
	_, err = f.Write(key)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("write key file %s: %w", name, pathless(err))
	}
	if err := os.Link(tmp, keyFile); err != nil {
		var le *os.LinkError
		if errors.As(err, &le) {
			err = le.Err
		}
		return fmt.Errorf("create key file %s: %w", name, err)
	}
	return nil
}

// createKeyFile creates a new file that only the user mirror runs as can read; tests replace it.
var createKeyFile = fileperm.Create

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
