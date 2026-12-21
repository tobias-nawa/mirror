// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package releasetest signs releases of mirror for tests: a main, a spare, and a timestamp key of type ssh-ed25519,
// the release files, and their SSH signatures as `ssh-keygen -Y sign` writes them (PROTOCOL.sshsig in OpenSSH).
// Only test files import it.
package releasetest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/release"
)

const timeLayout = "2006-01-02T15:04:05Z"

// Key is an ssh-ed25519 key pair.
type Key struct {
	priv ed25519.PrivateKey
	// Blob is the public key in SSH wire form.
	Blob []byte
}

// NewKey creates a key; crypto/rand never fails (https://pkg.go.dev/crypto/rand#Read).
func NewKey() Key {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return Key{priv: priv, Blob: putString(putString(nil, []byte("ssh-ed25519")), pub)}
}

// Sign returns the armored SSHSIG of msg in the namespace.
func (k Key) Sign(namespace string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	data := []byte("SSHSIG")
	for _, f := range [][]byte{[]byte(namespace), nil, []byte("sha512"), h[:]} {
		data = putString(data, f)
	}
	sig := putString(putString(nil, []byte("ssh-ed25519")), ed25519.Sign(k.priv, data))
	blob := binary.BigEndian.AppendUint32([]byte("SSHSIG"), 1)
	for _, f := range [][]byte{k.Blob, []byte(namespace), nil, []byte("sha512"), sig} {
		blob = putString(blob, f)
	}
	enc := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > 70 {
		b.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	b.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
	return []byte(b.String())
}

func putString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// Signer holds the three keys of a test release.
type Signer struct {
	Main, Spare, Stamp Key
}

// NewSigner creates the three keys.
func NewSigner() Signer {
	return Signer{Main: NewKey(), Spare: NewKey(), Stamp: NewKey()}
}

// Keys returns the keys for release.CheckWith.
func (s Signer) Keys() release.Keys {
	return release.Keys{Release: [][]byte{s.Main.Blob, s.Spare.Blob}, Timestamp: [][]byte{s.Stamp.Blob}}
}

// Release describes one release to sign.
type Release struct {
	Version   string
	Sequence  uint64
	Published time.Time
	Schema    uint64
	// Files are the files of the release by name.
	Files map[string][]byte
	// Revoke holds key ids for revoke lines.
	Revoke []string
}

// Files are the signed files of a release folder by name, ready to serve or to write.
type Files map[string][]byte

// Folder signs the manifest with the main key and a timestamp, issued at issued and valid for 7 days, and returns
// every file of the release folder.
func (s Signer) Folder(r Release, issued time.Time) Files {
	m := Manifest(r)
	ts := Timestamp(r.Sequence, m, issued, 7*24*time.Hour)
	out := Files{
		"release-manifest":      m,
		"release-manifest.sig":  s.Main.Sign(release.NamespaceRelease, m),
		"release-timestamp":     ts,
		"release-timestamp.sig": s.Stamp.Sign(release.NamespaceTimestamp, ts),
	}
	for name, b := range r.Files {
		out[name] = b
	}
	return out
}

// Manifest returns the text of a release manifest.
func Manifest(r Release) []byte {
	channel := "stable"
	if strings.Contains(r.Version, "-rc.") {
		channel = "candidate"
	}
	lines := []string{"mirror-release-manifest 1", "version " + r.Version, "channel " + channel,
		fmt.Sprintf("sequence %d", r.Sequence), "published " + r.Published.UTC().Format(timeLayout),
		fmt.Sprintf("schema %d", r.Schema)}
	for _, id := range r.Revoke {
		lines = append(lines, "revoke "+id)
	}
	for _, name := range slices.Sorted(maps.Keys(r.Files)) {
		h := sha256.Sum256(r.Files[name])
		lines = append(lines, fmt.Sprintf("file %s %d %x", name, len(r.Files[name]), h))
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// Timestamp returns the text of a release timestamp for the manifest.
func Timestamp(seq uint64, manifest []byte, issued time.Time, validity time.Duration) []byte {
	h := sha256.Sum256(manifest)
	return []byte(fmt.Sprintf("mirror-release-timestamp 1\nsequence %d\nmanifest %x\nissued %s\nexpires %s\n", seq, h,
		issued.UTC().Format(timeLayout), issued.Add(validity).UTC().Format(timeLayout)))
}
