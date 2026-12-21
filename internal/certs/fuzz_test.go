// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzParseCA feeds damaged CA files to the parser. It must return an error and never panic, and whatever it
// accepts must be a key that belongs to its certificate.
func FuzzParseCA(f *testing.F) {
	dir := filepath.Join(f.TempDir(), "ca")
	if _, err := LoadOrCreate(dir, defaultNames, Options{Now: newClock().now}); err != nil {
		f.Fatal(err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, certFileName))
	if err != nil {
		f.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, keyFileName))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(certPEM, keyPEM)
	f.Add(keyPEM, certPEM)
	f.Add(certPEM[:len(certPEM)/2], keyPEM)
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), []byte{})
	f.Fuzz(func(t *testing.T, certData, keyData []byte) {
		cert, key, err := parseCA(certData, keyData, start)
		if err != nil {
			return
		}
		if !key.PublicKey.Equal(cert.PublicKey) {
			t.Fatal("accepted a key that does not belong to the certificate")
		}
	})
}

// FuzzParseNames checks that every accepted name is a host name or an address in normalized form.
func FuzzParseNames(f *testing.F) {
	for _, s := range []string{"localhost", "127.0.0.1", "::1", "*.example", "a..b", "fe80::1%eth0", "A-1.Example"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		set, err := parseNames([]string{name})
		if err != nil {
			return
		}
		got := set.all[0]
		if len(set.ips) == 0 && (got != strings.ToLower(got) || checkDNSName(got) != nil) {
			t.Fatalf("accepted %q as %q", name, got)
		}
		if again, err := parseNames([]string{got}); err != nil || again.all[0] != got {
			t.Fatalf("normalized form %q of %q does not parse to itself", got, name)
		}
	})
}
