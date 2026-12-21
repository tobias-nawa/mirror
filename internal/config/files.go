// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// maxSecretSize is the largest secret file. A token or a password has some hundred bytes; 64 KiB also holds a
// private key in PEM, and a larger file is a wrong path rather than a secret.
const maxSecretSize = 64 << 10

// CheckFiles runs the checks of the start that read files and the environment (docs/concepts/07-configuration.md,
// A broken file stops the start): the database has its key file, the key file of encrypted blobs is sound, the CA
// folder holds both of its files or neither, the TLS and CA files exist, and private keys are readable by the
// service user only. With readSecrets it also
// resolves every secret reference; without, only the form of a reference is checked, which Load did.
//
// No finding repeats a path or a secret: the position points to the key in the file. The error is an ErrorList.
func (s *Settings) CheckFiles(readSecrets bool) error {
	c := &fileChecker{s: s}
	c.database()
	c.blobKey()
	c.authority()
	for _, p := range []struct {
		name string
		ln   *Listener
	}{{"repository", &s.Repository.Listener}, {"user", &s.User.Listener}, {"admin", &s.Admin.Listener}} {
		if p.ln.TLS == TLSCertificate {
			c.file(p.name+".tls_cert_file", p.ln.TLSCertFile, false)
			c.file(p.name+".tls_key_file", p.ln.TLSKeyFile, true)
		}
	}
	for _, name := range sortedKeys(s.Mirrors) {
		m := s.Mirrors[name]
		if m.UpstreamCAFile != "" {
			c.file("mirrors."+name+".upstream_ca_file", m.UpstreamCAFile, false)
		}
		if readSecrets {
			c.secret("mirrors."+name+".upstream_secret", m.UpstreamSecret)
		}
	}
	if s.OIDC.CAFile != "" {
		c.file("oidc.ca_file", s.OIDC.CAFile, false)
	}
	if readSecrets {
		c.secret("oidc.client_secret", s.OIDC.ClientSecret)
	}
	return c.errs.errOrNil()
}

type fileChecker struct {
	s    *Settings
	errs ErrorList
}

func (c *fileChecker) fail(key, msg string) {
	c.errs = append(c.errs, &Error{File: c.s.file, Pos: c.s.origin[key], Msg: key + ": " + msg})
}

// database refuses a database without its key file: a new key could not read it.
func (c *fileChecker) database() {
	dbExists := exists(c.s.Database.Path)
	if dbExists && !exists(c.s.Database.KeyFile) {
		c.fail("database.key_file", "the database exists and the key file does not. Restore the key file from the "+
			"backup; a new key cannot read the database.")
		return
	}
	if exists(c.s.Database.KeyFile) {
		c.file("database.key_file", c.s.Database.KeyFile, true)
	}
}

// authority refuses a CA folder with one of its two files: mirror creates both at the first start, and one alone
// means a lost key or a copied certificate.
func (c *fileChecker) authority() {
	crt := exists(filepath.Join(c.s.TLS.CADir, "ca.crt"))
	key := exists(filepath.Join(c.s.TLS.CADir, "ca.key"))
	switch {
	case crt != key:
		c.fail("tls.ca_dir", "the folder holds one of ca.crt and ca.key without the other. Restore the missing "+
			"file, or remove both to create a new CA.")
	case key:
		c.file("tls.ca_dir", filepath.Join(c.s.TLS.CADir, "ca.key"), true)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// file checks that path is a regular file and, with private, that only its owner can read it.
func (c *fileChecker) file(key, path string, private bool) {
	if msg := checkFile(path, private); msg != "" {
		c.fail(key, msg)
	}
}

func checkFile(path string, private bool) string {
	f, msg := openFile(path, private)
	if f != nil {
		f.Close()
	}
	return msg
}

// openFile opens path once and checks the open handle, so the file cannot be swapped between the check and the
// read: it must be a regular file and, with private, belong to the user who runs the check and be readable by that
// user only. The open does not wait for a writer, so a FIFO in place of the file cannot stop the check. On success
// the caller closes the file.
func openFile(path string, private bool) (*os.File, string) {
	f, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, "the file does not exist. Check the path."
	case err != nil:
		return nil, "cannot read the file: " + reason(err) + "."
	}
	info, err := f.Stat()
	msg := ""
	switch {
	case err != nil:
		msg = "cannot read the file: " + reason(err) + "."
	case !info.Mode().IsRegular():
		msg = "the path is not a regular file. Name a file."
	case private:
		msg = privateMode(fileperm.Check(f))
	}
	if msg != "" {
		f.Close()
		return nil, msg
	}
	return f, ""
}

// privateMode turns the result of fileperm.Check into a finding. Only the user who runs mirror may hold a secret or a
// private key (docs/concepts/07-configuration.md, Secrets).
func privateMode(err error) string {
	var pe *fileperm.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &pe) && pe.Owner:
		return msgOwner
	case errors.As(err, &pe):
		return msgOpen
	default:
		return msgUnchecked
	}
}

// reason returns the cause of a file error without the path, which the finding does not repeat.
func reason(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return "unknown error"
}

// secret resolves a reference as the start does and drops the value: the secret must exist and must not be empty
// (docs/concepts/07-configuration.md, Secrets).
func (c *fileChecker) secret(key string, ref SecretRef) {
	switch ref.Kind {
	case "env":
		if v, ok := os.LookupEnv(ref.Target); !ok || v == "" {
			c.fail(key, "the environment variable "+ref.Target+" is not set or is empty. Set it for the mirror "+
				"process.")
		}
	case "file":
		if msg := secretContent(ref.Target); msg != "" {
			c.fail(key, msg)
		}
	}
}

// secretContent checks that the file is private and holds a secret, and clears what it read.
func secretContent(path string) string {
	data, msg := readSecretFile(path)
	clear(data)
	return msg
}

// readSecretFile reads a secret file: private, at most maxSecretSize bytes, and not empty after one line break at the
// end is removed. It returns the secret without that line break, or the finding.
func readSecretFile(path string) ([]byte, string) {
	f, msg := openFile(path, true)
	if msg != "" {
		return nil, msg
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSecretSize+1))
	switch {
	case err != nil:
		clear(data)
		return nil, "cannot read the file: " + reason(err) + "."
	case len(data) > maxSecretSize:
		clear(data)
		return nil, "the file is larger than 64 KiB. Name the file that holds only the secret."
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	data = bytes.TrimSuffix(data, []byte("\r"))
	if len(data) == 0 {
		return nil, "the file is empty. Write the secret into it."
	}
	return data, ""
}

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
