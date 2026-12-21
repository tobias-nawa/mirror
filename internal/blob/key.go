// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// KeyFileName is the name of the key file of encrypted blobs. It is next to the key file of the database, outside
// the storage folder (decision 0026, decision 0072).
const KeyFileName = "blob.key"

// KeySize is the size of the key of encrypted blobs: 32 random bytes, the input of the key derivation of each blob.
const KeySize = 32

// redacted is the text form of a Key in every output.
const redacted = "blob.Key(redacted)"

// Key is the key of encrypted blobs. Its text, Go syntax, and JSON forms are redacted, so no log line, error, or API
// response can hold it. The zero value is not a key.
type Key struct {
	b [KeySize]byte
}

// String returns the redacted form.
func (Key) String() string { return redacted }

// GoString returns the redacted form, for %#v.
func (Key) GoString() string { return redacted }

// Format writes the redacted form for every verb, so no verb such as %x prints the bytes.
func (Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// MarshalJSON returns the redacted form as a JSON string.
func (Key) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText returns the redacted form, for encoders that use encoding.TextMarshaler.
func (Key) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// CreateKey writes a new key file of random bytes that only the user mirror runs as can read. It refuses a name
// that exists, also as a link, so it never replaces a key. Errors name the file, not its full path.
func CreateKey(path string) error {
	name := filepath.Base(path)
	var k Key
	defer clear(k.b[:])
	// crypto/rand.Read never returns an error (https://pkg.go.dev/crypto/rand#Read).
	_, _ = rand.Read(k.b[:])
	f, err := fileperm.Create(path)
	if err != nil {
		return fmt.Errorf("create key file %s: %w", name, pathless(err))
	}
	_, err = f.Write(k.b[:])
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return errors.Join(fmt.Errorf("write key file %s: %w", name, pathless(err)), os.Remove(path))
	}
	return nil
}

// ReadKey reads the key file of encrypted blobs: a regular file, not a link, of exactly KeySize bytes, that only the
// user mirror runs as can read. Errors name the file, not its full path, and never hold a byte of the key.
func ReadKey(path string) (*Key, error) {
	name := filepath.Base(path)
	f, err := openKeyFile(path, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	// One byte more than the key, so a file that grew after the check is refused too.
	buf := make([]byte, KeySize+1)
	defer clear(buf)
	n, err := io.ReadFull(f, buf)
	if n != KeySize || !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("key file %s has %s; a key has %d bytes. Restore the file from a backup, or remove "+
			"it: mirror then fetches the encrypted blobs again", name, sizeText(n), KeySize)
	}
	k := &Key{}
	copy(k.b[:], buf)
	return k, nil
}

// sizeText describes the length that ReadKey read.
func sizeText(n int) string {
	if n > KeySize {
		return fmt.Sprintf("more than %d bytes", KeySize)
	}
	return fmt.Sprintf("%d bytes", n)
}

// openKeyFile opens a key file after checks on its name and its handle: no link, a regular file, the same file as
// the name showed, and private to the user mirror runs as.
func openKeyFile(path, name string) (*os.File, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", name, pathless(err))
	}
	switch {
	case li.Mode()&fs.ModeSymlink != 0:
		// A link can point to a file whose rights are checked here and be changed to point elsewhere later.
		return nil, fmt.Errorf("key file %s is a symbolic link; use the file itself", name)
	case !li.Mode().IsRegular():
		// Checked before the open: an open of a FIFO for reading waits for a writer.
		return nil, fmt.Errorf("key file %s is not a regular file", name)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|keyOpenFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", name, pathless(err))
	}
	fi, err := f.Stat()
	switch {
	case err != nil:
		err = fmt.Errorf("key file %s: %w", name, pathless(err))
	case !os.SameFile(li, fi):
		err = fmt.Errorf("key file %s was replaced while it was read; start again", name)
	default:
		if perr := fileperm.Check(f); perr != nil {
			err = fmt.Errorf("key file %s: %w", name, perr)
		}
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// pathless drops the path from an error of the os package, so a message does not show where a key is kept.
// errors.Is still sees the cause, such as fs.ErrNotExist.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
