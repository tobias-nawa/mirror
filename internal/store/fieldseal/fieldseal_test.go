// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package fieldseal

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"strings"
	"testing"
)

func TestSealAndOpen(t *testing.T) {
	aead, err := New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed := Seal(aead, []byte("hash"), "users.password_hash.1")
	if got, err := Open(aead, sealed, "users.password_hash.1"); err != nil || string(got) != "hash" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	other, err := New(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		aead   cipher.AEAD
		sealed []byte
		field  string
	}{
		"another row":    {aead, sealed, "users.password_hash.2"},
		"another key":    {other, sealed, "users.password_hash.1"},
		"another format": {aead, append([]byte{2}, sealed[1:]...), "users.password_hash.1"},
		"empty":          {aead, nil, "users.password_hash.1"},
	} {
		_, err := Open(c.aead, c.sealed, c.field)
		if !errors.Is(err, ErrOpen) || strings.Contains(err.Error(), "hash\"") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
