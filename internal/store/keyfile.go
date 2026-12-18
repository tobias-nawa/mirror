// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"modernc.org/sqlite/vfs/xts"
)

// ErrKeyFileRights means that someone other than the user mirror runs as can read or change the key file.
var ErrKeyFileRights = errors.New("the key file is open to other users")

// readKey reads the key of the database: a regular file of exactly xts.KeySize bytes that only the user mirror runs
// as can read. Errors name the file, not its full path.
func readKey(keyFile string) ([]byte, error) {
	name := filepath.Base(keyFile)
	link, err := os.Lstat(keyFile)
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", name, pathless(err))
	}
	if link.Mode()&fs.ModeSymlink != 0 {
		// A link can point to a file whose rights are checked here and be changed to point elsewhere later.
		return nil, fmt.Errorf("key file %s is a symbolic link; configure the path of the file itself", name)
	}
	f, err := os.Open(keyFile)
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", name, pathless(err))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", name, pathless(err))
	}
	switch {
	case !os.SameFile(link, info):
		return nil, fmt.Errorf("key file %s was replaced while it was read; start again", name)
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("key file %s is not a regular file", name)
	case info.Size() != xts.KeySize:
		return nil, fmt.Errorf("key file %s has %d bytes; a key has %d", name, info.Size(), xts.KeySize)
	}
	if err := checkKeyFileRights(name, info); err != nil {
		return nil, err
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

// pathless drops the path from an error of the os package, so that a message does not show where the key or the
// database is kept. errors.Is still sees the cause, such as fs.ErrNotExist.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
