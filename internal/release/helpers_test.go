// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

// testKey signs in the SSHSIG wire format with crypto/ed25519, as ssh-keygen -Y sign does.
type testKey struct {
	priv ed25519.PrivateKey
	blob []byte
	sk   bool
	app  string
}

func newKey(_ *testing.T, sk bool) testKey { return makeKey(sk) }

// makeKey creates a key; crypto/rand never fails (https://pkg.go.dev/crypto/rand#Read).
func makeKey(sk bool) testKey {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	k := testKey{priv: priv, sk: sk, app: "ssh:"}
	typ := typeEd25519
	if sk {
		typ = typeSKEd25519
	}
	k.blob = putString(nil, []byte(typ))
	k.blob = putString(k.blob, pub)
	if sk {
		k.blob = putString(k.blob, []byte(k.app))
	}
	return k
}

// sigParts are the fields of one signature; tests change one to reach a refusal.
type sigParts struct {
	magic     string
	version   uint32
	namespace string
	reserved  string
	hash      string
	flags     byte
	sigType   string
	trailing  []byte
}

func (k testKey) sign(namespace string, msg []byte) []byte {
	return k.signParts(sigParts{namespace: namespace}, msg)
}

func (k testKey) signParts(p sigParts, msg []byte) []byte {
	if p.magic == "" {
		p.magic = magic
	}
	if p.version == 0 {
		p.version = sigVersion
	}
	if p.hash == "" {
		p.hash = hashSHA512
	}
	if p.flags == 0 {
		p.flags = skUserPresent
	}
	s := signature{namespace: p.namespace, reserved: []byte(p.reserved), hash: p.hash, app: []byte(k.app),
		flags: p.flags, counter: 7}
	data := s.signedData(msg)
	typ := typeEd25519
	if k.sk {
		typ = typeSKEd25519
		app := sha256.Sum256(s.app)
		d := sha256.Sum256(data)
		b := append(app[:], s.flags)
		b = binary.BigEndian.AppendUint32(b, s.counter)
		data = append(b, d[:]...)
	}
	if p.sigType != "" {
		typ = p.sigType
	}
	sig := putString(nil, []byte(typ))
	sig = putString(sig, ed25519.Sign(k.priv, data))
	if k.sk {
		sig = append(sig, s.flags)
		sig = binary.BigEndian.AppendUint32(sig, s.counter)
	}
	blob := []byte(p.magic)
	blob = binary.BigEndian.AppendUint32(blob, p.version)
	blob = putString(blob, k.blob)
	blob = putString(blob, []byte(p.namespace))
	blob = putString(blob, []byte(p.reserved))
	blob = putString(blob, []byte(p.hash))
	blob = putString(blob, sig)
	return armor(append(blob, p.trailing...))
}

// armor wraps a blob as ssh-keygen does, at 70 characters a line.
func armor(blob []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString(armorBegin + "\n")
	for len(enc) > 70 {
		b.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	b.WriteString(enc + "\n" + armorEnd + "\n")
	return []byte(b.String())
}

var published = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

// manifestText is a valid manifest of the version with the sequence number and the extra lines before the files.
func manifestText(version string, seq uint64, extra ...string) []byte {
	channel := "stable"
	if strings.Contains(version, "-rc.") {
		channel = "candidate"
	}
	h := sha256.Sum256([]byte("program"))
	lines := []string{"mirror-release-manifest 1", "version " + version, "channel " + channel,
		fmt.Sprintf("sequence %d", seq), "published " + published.Format(timeLayout), "schema 23"}
	lines = append(lines, extra...)
	lines = append(lines, "file "+BinaryName(version, "linux", "amd64")+" 7 "+hex.EncodeToString(h[:]))
	return []byte(strings.Join(lines, "\n") + "\n")
}

func timestampText(seq uint64, manifest []byte, issued time.Time, validity time.Duration) []byte {
	h := sha256.Sum256(manifest)
	return []byte(fmt.Sprintf("mirror-release-timestamp 1\nsequence %d\nmanifest %x\nissued %s\nexpires %s\n", seq,
		h, issued.Format(timeLayout), issued.Add(validity).Format(timeLayout)))
}

// release is a signed release in a test: a main and a spare key, a timestamp key, and the keyring with them.
type release struct {
	main, spare, stamp testKey
	keys               keyring
}

func newRelease(t *testing.T) release {
	t.Helper()
	r := release{main: newKey(t, false), spare: newKey(t, true), stamp: newKey(t, false)}
	r.keys = keyring{release: [][]byte{r.main.blob, r.spare.blob}, timestamp: [][]byte{r.stamp.blob}}
	return r
}

// input signs the manifest with the key and adds a timestamp for it, valid from now for 7 days.
func (r release) input(signer testKey, manifest []byte, seq uint64, now time.Time) Input {
	ts := timestampText(seq, manifest, now.Add(-time.Hour), 7*24*time.Hour)
	return Input{Manifest: manifest, ManifestSig: signer.sign(NamespaceRelease, manifest), Timestamp: ts,
		TimestampSig: r.stamp.sign(NamespaceTimestamp, ts)}
}
