// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
)

// Size limits of the files that a key names. A certificate chain or a CA bundle in PEM has a few KiB; 1 MiB also
// holds a long chain. A private key in PEM is under 4 KiB, and a secret file holds at most maxSecretSize.
const (
	MaxCertFile = 1 << 20
	MaxKeyFile  = maxSecretSize
)

// OpenFile opens path once, without waiting for a writer, and checks the open handle: a regular file and, with
// private, readable by the user who runs mirror only. The error names no path. On success the caller closes the file.
func OpenFile(path string, private bool) (*os.File, error) {
	f, msg := openFile(path, private)
	if msg != "" {
		return nil, errors.New(msg)
	}
	return f, nil
}

// ReadFile reads a file that OpenFile opens, of at most limit bytes.
func ReadFile(path string, private bool, limit int64) ([]byte, error) {
	f, err := OpenFile(path, private)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	switch {
	case err != nil:
		return nil, errors.New("cannot read the file: " + reason(err) + ".")
	case int64(len(data)) > limit:
		clear(data)
		return nil, fmt.Errorf("the file is larger than %d bytes", limit)
	}
	return data, nil
}

// Content is the SHA-256 hash of a file that a key names. Private marks a private key or a secret: its hash is
// compared, never shown.
type Content struct {
	Sum     [sha256.Size]byte
	Private bool
}

// namedFile is one file that a key names.
type namedFile struct {
	key     string
	path    string
	private bool
}

// namedFiles returns the files that a reload reads again (docs/concepts/07-configuration.md, Reload): the
// certificate and key of each port in the mode certificate, the CA files of the upstreams and of OIDC, and the
// secret files.
func (s *Settings) namedFiles() []namedFile {
	var out []namedFile
	for _, p := range s.ports() {
		if p.ln.TLS == TLSCertificate {
			out = append(out, namedFile{p.name + ".tls_cert_file", p.ln.TLSCertFile, false},
				namedFile{p.name + ".tls_key_file", p.ln.TLSKeyFile, true})
		}
	}
	secret := func(key string, ref SecretRef) {
		if ref.Kind == "file" {
			out = append(out, namedFile{key, ref.Target, true})
		}
	}
	for _, name := range sortedKeys(s.Mirrors) {
		m := s.Mirrors[name]
		if m.UpstreamCAFile != "" {
			out = append(out, namedFile{"mirrors." + name + ".upstream_ca_file", m.UpstreamCAFile, false})
		}
		secret("mirrors."+name+".upstream_secret", m.UpstreamSecret)
	}
	if s.OIDC.CAFile != "" {
		out = append(out, namedFile{"oidc.ca_file", s.OIDC.CAFile, false})
	}
	secret("oidc.client_secret", s.OIDC.ClientSecret)
	return out
}

// Contents returns the content of every file that a reload reads again, by key. A file that cannot be read is left
// out: CheckFiles and the start report it.
func (s *Settings) Contents() map[string]Content {
	out := map[string]Content{}
	for _, f := range s.namedFiles() {
		limit := int64(MaxCertFile)
		if f.private {
			limit = MaxKeyFile
		}
		data, err := ReadFile(f.path, f.private, limit)
		if err != nil {
			continue
		}
		out[f.key] = Content{Sum: sha256.Sum256(data), Private: f.private}
		clear(data)
	}
	return out
}

// contentSuffix marks the change of the content of a file, next to the change of its path.
const contentSuffix = " (content)"

// ContentChanges returns one Change per key whose file has another content in next than in old, sorted by key: the
// SHA-256 fingerprints of a certificate or a CA file, and only "content changed" for a private key or a secret. A
// key that one side does not name shows as a change of its path in Diff.
func ContentChanges(old, next map[string]Content) []Change {
	var out []Change
	for key, c := range next {
		prev, ok := old[key]
		if !ok || prev == c {
			continue
		}
		ch := Change{Key: key + contentSuffix, New: "content changed"}
		if !c.Private && !prev.Private {
			ch.Old, ch.New = fingerprint(prev.Sum), fingerprint(c.Sum)
		}
		out = append(out, ch)
	}
	slices.SortFunc(out, func(a, b Change) int {
		switch {
		case a.Key < b.Key:
			return -1
		case a.Key > b.Key:
			return 1
		}
		return 0
	})
	return out
}

func fingerprint(sum [sha256.Size]byte) string {
	return "sha256:" + hex.EncodeToString(sum[:])
}
