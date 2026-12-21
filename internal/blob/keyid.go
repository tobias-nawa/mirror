// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// KeyIDFileName is the name of the key id file in the storage folder, for the config check, which cannot import
// this package. A folder with this file holds encrypted blobs, or may.
const KeyIDFileName = keyIDName

// keyIDName is the file in the storage folder that names the key of its encrypted blobs (decision 0072). It holds
// a value derived from the key, never the key.
const keyIDName = "blob-key-id"

// keyIDInfo is the HKDF info label of the key id; its own label keeps it apart from every file key (RFC 5869,
// section 3.2).
const keyIDInfo = "mirror blob key id v1"

// ErrWrongKey means the key does not belong to the storage folder: its encrypted blobs were written with another
// key. Open refuses to start, so no blob goes to quarantine for a key mix-up.
var ErrWrongKey = errors.New("the key file does not belong to this storage folder")

// keyID derives the id of k. HKDF-SHA256 is one-way, so the id tells nothing about the key.
func keyID(k *Key) []byte {
	// hkdf.Key fails only for a length over 255 hash sizes (RFC 5869, section 2.3).
	id, _ := hkdf.Key(sha256.New, k.b[:], nil, keyIDInfo, sha256.Size)
	return id
}

// checkKeyID compares the key of the store with the key id in the folder. A store with a key writes the id on its
// first start; a store without a key, or with another key, on a folder that has an id refuses to start.
func (s *Store) checkKeyID() error {
	if s.replacing {
		return nil
	}
	got, err := s.readKeyID()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if s.key == nil {
			return nil
		}
		return s.writeKeyID(keyID(s.key))
	case err != nil:
		return err
	case s.key == nil:
		return fmt.Errorf("%w: the storage folder holds encrypted blobs; start mirror with the key file of this "+
			"storage folder", ErrNoKey)
	case subtle.ConstantTimeCompare(got, keyID(s.key)) != 1:
		return fmt.Errorf("%w: its encrypted blobs were written with another key. Restore the key file of this "+
			"storage folder from a backup", ErrWrongKey)
	}
	return nil
}

// readKeyID reads the key id: a regular file, not a link, of exactly sha256.Size bytes, private like a blob.
func (s *Store) readKeyID() ([]byte, error) {
	li, err := s.root.Lstat(keyIDName)
	if err != nil {
		return nil, fmt.Errorf("check %s: %w", keyIDName, err)
	}
	if !li.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file (%s)", ErrLayout, keyIDName, li.Mode().Type())
	}
	f, err := s.root.Open(keyIDName)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", keyIDName, err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !os.SameFile(li, fi) {
		return nil, fmt.Errorf("%w: %s changed while it was opened", ErrLayout, keyIDName)
	}
	if err := checkHandle(keyIDName, f); err != nil {
		return nil, err
	}
	buf := make([]byte, sha256.Size+1)
	if n, err := io.ReadFull(f, buf); n != sha256.Size || !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("%w: %s does not hold %d bytes", ErrLayout, keyIDName, sha256.Size)
	}
	return buf[:sha256.Size], nil
}

// writeKeyID writes the key id through a synced temp file and a rename, so the folder never holds half an id.
func (s *Store) writeKeyID(id []byte) error {
	var b [16]byte
	_, _ = rand.Read(b[:])
	name := hex.EncodeToString(b[:])
	f, err := s.tmp.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return fmt.Errorf("write %s: %w", keyIDName, err)
	}
	_, err = f.Write(id)
	if err = errors.Join(err, checkHandle(keyIDName, f), f.Sync(), f.Close()); err == nil {
		err = s.rootDirIs(dirTmp, s.tmp)
	}
	if err == nil {
		err = s.root.Rename(filepath.Join(dirTmp, name), keyIDName)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", keyIDName, err), s.tmp.Remove(name))
	}
	return syncDir(s.root, ".")
}
