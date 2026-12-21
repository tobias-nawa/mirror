// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package certs holds the certificate authority (CA) of mirror. It creates the CA key and the CA certificate at the
// first start, loads them later, and issues and renews the server certificate for the names clients use. The CA key
// never leaves this package: no exported function or field returns it.
package certs

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// File names in the CA folder (docs/use/config-reference.md, tls.ca_dir). ca.crt is the root certificate that
// clients trust. ca-issuer.crt is the intermediate certificate that signs the server certificates, and ca.key is its
// key. The key of the root certificate is never stored (decision 0073).
const (
	certFileName   = "ca.crt"
	issuerFileName = "ca-issuer.crt"
	keyFileName    = "ca.key"
)

const (
	// caYears is the life of the CA certificate. The CA certificate is the one file that every client trusts, so a new
	// one means work on every client; the key that signs with it stays on the host. Ten years keeps that work rare.
	caYears = 10

	// backdate moves NotBefore into the past, so a client whose clock is up to one hour behind accepts a certificate
	// that was just issued.
	backdate = time.Hour
)

// ErrNotFound is returned by Load when the CA folder holds none of the CA files.
var ErrNotFound = errors.New("certs: no CA in this folder")

// Options changes how a CA is loaded and how it issues certificates. The zero value is ready to use.
type Options struct {
	// Now returns the current time. When nil, the CA uses time.Now. Tests set it to move the clock.
	Now func() time.Time
}

func (o Options) clock() func() time.Time {
	if o.Now == nil {
		return time.Now
	}
	return o.Now
}

// CA is the certificate authority of mirror, loaded from its folder: the root certificate that clients trust, and
// the intermediate certificate with its key that signs. It is safe for concurrent use.
type CA struct {
	key      *ecdsa.PrivateKey // the key of issuer
	cert     *x509.Certificate // the root certificate, ca.crt
	issuer   *x509.Certificate // the intermediate certificate, ca-issuer.crt
	certPEM  []byte
	certPath string
	created  bool
	now      func() time.Time
	mu       sync.Mutex   // guards unlock
	unlock   func() error // releases the lock of Open; nil when not held
}

// LoadOrCreate loads the CA from dir. When dir holds none of the CA files, it creates dir with mode 0700 if needed,
// then a new CA that may sign only for names, and loads it. names follow the rules of NewServer and are checked also
// when the CA exists. Every other state of the folder is an error. It holds a lock on dir throughout, so starts at
// the same time all get the same CA, and it never replaces a CA file.
func LoadOrCreate(dir string, names []string, opts Options) (*CA, error) {
	ca, unlock, err := open(dir, names, opts)
	if err != nil {
		return nil, err
	}
	if err := unlock(); err != nil {
		return nil, fileError(lockFileName, err)
	}
	return ca, nil
}

// Open is LoadOrCreate, and keeps the lock on dir until Close. A node holds it for its whole run, so Replace refuses
// to replace the CA that the node signs with, and a second mirror on the same folder waits for the lock, then fails.
func Open(dir string, names []string, opts Options) (*CA, error) {
	ca, unlock, err := open(dir, names, opts)
	if err != nil {
		return nil, err
	}
	ca.unlock = unlock
	return ca, nil
}

func open(dir string, names []string, opts Options) (*CA, func() error, error) {
	set, err := parseNames(names)
	if err != nil {
		return nil, nil, err
	}
	if err := ensureDir(dir); err != nil {
		return nil, nil, err
	}
	unlock, err := lockDir(dir, lockWait)
	if err != nil {
		return nil, nil, err
	}
	ca, err := Load(dir, opts)
	if errors.Is(err, ErrNotFound) {
		ca, err = createAndLoad(dir, set, opts)
	}
	if err != nil {
		_ = unlock()
		return nil, nil, err
	}
	return ca, unlock, nil
}

// Close releases the lock that Open took on the CA folder. It does nothing for a CA from LoadOrCreate or Load, and
// on a second call.
func (c *CA) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	unlock := c.unlock
	c.unlock = nil
	if unlock == nil {
		return nil
	}
	if err := unlock(); err != nil {
		return fileError(lockFileName, err)
	}
	return nil
}

// createAndLoad creates a CA in dir, which holds none of the CA files, and loads it. Loading what was written checks
// the files on disk.
func createAndLoad(dir string, names nameSet, opts Options) (*CA, error) {
	if err := create(dir, names, opts.clock()().Round(0)); err != nil {
		return nil, err
	}
	ca, err := Load(dir, opts)
	if err != nil {
		return nil, err
	}
	ca.created = true
	return ca, nil
}

// Load loads the CA from dir. It returns an error that wraps ErrNotFound when dir is missing or holds none of the CA
// files. It fails when a file is missing, when the key is not private to the user mirror runs as, when the key does
// not belong to the intermediate certificate, when the root does not sign the intermediate, when a certificate is
// not valid now, and when either certificate does not limit the names it may sign for.
// Load takes no lock: during a first start it may see a part of the files, and fails.
func Load(dir string, opts Options) (*CA, error) {
	now := opts.clock()
	if err := checkDirAt(dir); err != nil {
		return nil, err
	}
	if err := checkFiles(dir); err != nil {
		return nil, err
	}
	var data [3][]byte
	for i, name := range []string{certFileName, issuerFileName, keyFileName} {
		b, err := readFile(filepath.Join(dir, name), name, name == keyFileName)
		if err != nil {
			return nil, err
		}
		data[i] = b
	}
	root, issuer, key, err := parseCA(data[0], data[1], data[2], now().Round(0))
	if err != nil {
		return nil, err
	}
	return &CA{key: key, cert: root, issuer: issuer, certPEM: data[0], certPath: filepath.Join(dir, certFileName),
		now: now}, nil
}

// checkFiles fails when some of the CA files exist and others do not: a new CA must not replace a part of an old
// one.
func checkFiles(dir string) error {
	var have, missing []string
	for _, name := range []string{certFileName, issuerFileName, keyFileName} {
		ok, err := exists(filepath.Join(dir, name), name)
		if err != nil {
			return err
		}
		if ok {
			have = append(have, name)
		} else {
			missing = append(missing, name)
		}
	}
	switch {
	case len(have) == 0:
		return ErrNotFound
	case len(missing) == 0:
		return nil
	case len(missing) == 1 && missing[0] == issuerFileName:
		// The form of the CA before the intermediate (decision 0073); restoring a file from a backup cannot help.
		return fmt.Errorf("certs: the CA folder holds ca.crt and ca.key without ca-issuer.crt: a CA with one level, "+
			"which this version of mirror does not use; %s", newCAHint)
	}
	return fmt.Errorf("certs: the CA folder holds %s without %s; restore the missing files from a backup, or run "+
		"\"mirror certs new-ca\" to create a new CA that every client must trust again",
		strings.Join(have, " and "), strings.Join(missing, " and "))
}

// newSerial returns a positive serial number with 128 random bits; RFC 5280, section 4.1.2.2, allows up to 20 octets
// and the CA/Browser Forum Baseline Requirements, section 7.1, ask for at least 64 random bits.
func newSerial() (*big.Int, error) {
	buf := make([]byte, 16)
	for {
		if _, err := io.ReadFull(random, buf); err != nil {
			return nil, fmt.Errorf("certs: create a serial number: %w", err)
		}
		// Zero is not a positive serial number. The chance is 2^-128, but the check costs nothing.
		if n := new(big.Int).SetBytes(buf); n.Sign() > 0 {
			return n, nil
		}
	}
}

// Created reports whether LoadOrCreate created this CA, so the start can say so.
func (c *CA) Created() bool { return c.created }

// CertPath returns the path of the CA certificate, the file that clients get.
func (c *CA) CertPath() string { return c.certPath }

// CertificatePEM returns a copy of the CA certificate in PEM, as it is in ca.crt. It is public.
func (c *CA) CertificatePEM() []byte { return append([]byte(nil), c.certPEM...) }

// Fingerprint returns the SHA-256 fingerprint of the CA certificate as lowercase hex without separators.
func (c *CA) Fingerprint() string {
	sum := sha256.Sum256(c.cert.Raw)
	return hex.EncodeToString(sum[:])
}

// NotAfter returns the end of the validity of the CA: of the root certificate or of the intermediate, whichever
// ends first.
func (c *CA) NotAfter() time.Time { return minTime(c.cert.NotAfter, c.issuer.NotAfter) }

// String returns the fingerprint of the CA and never the key.
func (c *CA) String() string {
	if c == nil {
		return "certs.CA(nil)"
	}
	return "certs.CA(sha256:" + c.Fingerprint() + ", key redacted)"
}

// GoString is String, so %#v does not print the key.
func (c *CA) GoString() string { return c.String() }

// Format prints String for every verb, so no verb prints the key.
func (c *CA) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// MarshalJSON writes the fingerprint and never the key.
func (c *CA) MarshalJSON() ([]byte, error) {
	if c == nil {
		return []byte("null"), nil
	}
	return json.Marshal(struct {
		Fingerprint string `json:"fingerprint"`
	}{c.Fingerprint()})
}
