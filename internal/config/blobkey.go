// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// BlobKeyFileName is the key file of encrypted blobs, in the folder of database.key_file (decision 0072). It is
// blob.KeyFileName: config imports no storage package, and a test of cmd/mirror holds the two equal.
const BlobKeyFileName = "blob.key"

// BlobKeyIDFileName is the file in the storage folder that holds the id of the key; blob writes it at the first
// start with a key. A test of cmd/mirror holds it equal to blob.KeyIDFileName.
const BlobKeyIDFileName = "blob-key-id"

// blobKeySize is the size of the key, blob.KeySize: 256 bits for AES-256-GCM.
const blobKeySize = 32

// msgReplaceKey is the way out when the key of encrypted blobs is lost or damaged.
const msgReplaceKey = "Restore blob.key from the backup, or run mirror storage replace-key: the encrypted blobs " +
	"are then fetched again."

// BlobKeyFile is the path of the key file of encrypted blobs.
func (s *Settings) BlobKeyFile() string {
	return filepath.Join(filepath.Dir(s.Database.KeyFile), BlobKeyFileName)
}

// blobKey checks the key file of encrypted blobs as the start reads it, and never shows a byte of it: a regular
// file, not a link, private, of 32 bytes, not all zero. A missing file is created at the start, unless the storage
// folder has a key id: then blobs were encrypted with a key that is gone.
func (c *fileChecker) blobKey() {
	info, err := os.Lstat(c.s.BlobKeyFile())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if exists(filepath.Join(c.s.Storage.Dir, BlobKeyIDFileName)) {
			c.fail("database.key_file", "blob.key next to the key file does not exist, and the storage folder "+
				"holds blobs encrypted with it. "+msgReplaceKey)
		}
		return
	case err != nil:
		// The folder of the key file cannot be read: the check of database.key_file and the start report it.
		return
	case info.Mode().Type() == fs.ModeSymlink:
		c.fail("database.key_file", "blob.key next to the key file is a link. Put the file in its place.")
		return
	}
	key, msg := blobKeyContent(c.s.BlobKeyFile())
	defer clear(key)
	if msg == "" {
		msg = matchKeyID(key, filepath.Join(c.s.Storage.Dir, BlobKeyIDFileName))
	}
	if msg != "" {
		c.fail("database.key_file", "blob.key next to the key file: "+msg)
	}
}

// blobKeyIDInfo is the HKDF info of the key id, as blob derives it (decision 0072). A test of cmd/mirror checks
// that a key the start accepts passes here, and that another one fails.
const blobKeyIDInfo = "mirror blob key id v1"

// matchKeyID compares the key with the key id in the storage folder, as the start does, so the check finds a key
// that the start would refuse. A folder without a key id passes: the start writes it.
func matchKeyID(key []byte, idPath string) string {
	if !exists(idPath) {
		return ""
	}
	id, err := ReadFile(idPath, true, sha256.Size)
	switch {
	case err != nil:
		return "cannot read blob-key-id in the storage folder: " + err.Error()
	case len(id) != sha256.Size:
		return "blob-key-id in the storage folder does not hold 32 bytes. " + msgReplaceKey
	}
	// hkdf.Key fails only for a length over 255 hash sizes (RFC 5869, section 2.3).
	want, _ := hkdf.Key(sha256.New, key, nil, blobKeyIDInfo, sha256.Size)
	if subtle.ConstantTimeCompare(id, want) != 1 {
		return "the key does not belong to the storage folder. " + msgReplaceKey
	}
	return ""
}

// blobKeyContent reads the key file and checks its size and bytes. It returns the key, which the caller clears.
func blobKeyContent(path string) ([]byte, string) {
	f, msg := openFile(path, true)
	if msg != "" {
		return nil, msg
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, blobKeySize+1))
	switch {
	case err != nil:
		clear(data)
		return nil, "cannot read the file: " + reason(err) + "."
	case len(data) != blobKeySize:
		clear(data)
		return nil, "the file does not hold a key of 32 bytes. " + msgReplaceKey
	}
	for _, b := range data {
		if b != 0 {
			return data, ""
		}
	}
	return nil, "the file holds only zero bytes. " + msgReplaceKey
}
