// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestKeyIDWritten(t *testing.T) {
	s, dir, k := newKeyStore(t)
	id, err := os.ReadFile(filepath.Join(dir, keyIDName))
	if err != nil || !bytes.Equal(id, keyID(k)) || bytes.Contains(id, k.b[:8]) {
		t.Fatalf("key id: %d bytes, %v", len(id), err)
	}
	if names := tmpEntries(t, dir); len(names) != 0 {
		t.Fatalf("temp files left: %v", names)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenWithKey(dir, k)
	if err != nil {
		t.Fatalf("second start with the same key: %v", err)
	}
	_ = s2.Close()
	// A folder of a store without a key gets no id, and a key can be added later.
	plainDir := filepath.Join(t.TempDir(), "plain")
	openClose(t, plainDir)
	if _, err := os.Stat(filepath.Join(plainDir, keyIDName)); err == nil {
		t.Fatal("a store without a key wrote a key id")
	}
}

func TestKeyIDBroken(t *testing.T) {
	cases := []struct {
		name  string
		plant func(p string) error
	}{
		{"short", func(p string) error { return os.WriteFile(p, []byte("x"), 0o600) }},
		{"long", func(p string) error { return os.WriteFile(p, make([]byte, 33), 0o600) }},
		{"folder", func(p string) error { return os.Mkdir(p, 0o700) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, dir, k := newKeyStore(t)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, keyIDName)
			if err := errors.Join(os.Remove(p), tc.plant(p)); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenWithKey(dir, k); !errors.Is(err, ErrLayout) {
				t.Fatalf("OpenWithKey: %v, want ErrLayout", err)
			}
		})
	}
}
