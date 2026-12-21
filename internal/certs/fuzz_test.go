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
// accepts must be a key that belongs to the intermediate, and an intermediate that the root signed.
func FuzzParseCA(f *testing.F) {
	dir := filepath.Join(f.TempDir(), "ca")
	if _, err := LoadOrCreate(dir, defaultNames, Options{Now: newClock().now}); err != nil {
		f.Fatal(err)
	}
	var files [3][]byte
	for i, name := range []string{certFileName, issuerFileName, keyFileName} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			f.Fatal(err)
		}
		files[i] = data
	}
	root, issuer, key := files[0], files[1], files[2]
	f.Add(root, issuer, key)
	f.Add(key, root, issuer)
	f.Add(root, root, key)
	f.Add(root[:len(root)/2], issuer, key)
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), issuer, []byte{})
	f.Fuzz(func(t *testing.T, rootData, issuerData, keyData []byte) {
		root, issuer, key, err := parseCA(rootData, issuerData, keyData, start)
		if err != nil {
			return
		}
		if !key.PublicKey.Equal(issuer.PublicKey) || issuer.CheckSignatureFrom(root) != nil {
			t.Fatal("accepted a key that does not belong to the intermediate, or an intermediate the root did not sign")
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
