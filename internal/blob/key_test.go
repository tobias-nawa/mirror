// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, KeyFileName)
	if err := CreateKey(path); err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	k, err := ReadKey(path)
	if err != nil {
		t.Fatalf("ReadKey: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, k.b[:]) || bytes.Equal(raw, make([]byte, KeySize)) {
		t.Fatalf("key file holds %d bytes, %v", len(raw), err)
	}
	if err := CreateKey(path); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("CreateKey over a key: %v, want fs.ErrExist", err)
	}
	if again, _ := ReadKey(path); again == nil || *again.b != *k.b {
		t.Fatal("a second read gives another key")
	}
	if err := CreateKey(filepath.Join(dir, "missing", "k")); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatalf("CreateKey in a missing folder: %v", err)
	}
}

func TestReadKeyRefuses(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, n int) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, bytes.Repeat([]byte{7}, n), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name string
		path string
		want string
	}{
		{"missing", filepath.Join(dir, "missing.key"), "missing.key"},
		{"short", write("short.key", KeySize-1), "31 bytes"},
		{"long", write("long.key", KeySize+1), "more than 32 bytes"},
		{"empty", write("empty.key", 0), "0 bytes"},
		{"folder", dir, "not a regular file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, err := ReadKey(tc.path)
			if err == nil || k != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ReadKey: %v, want %q", err, tc.want)
			}
			if tc.path != dir && strings.Contains(err.Error(), dir) {
				t.Fatalf("the error names the full path: %v", err)
			}
		})
	}
}

func TestReadKeyRefusesLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.key")
	if err := CreateKey(target); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	symlinkOrSkip(t, target, link)
	if _, err := ReadKey(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("ReadKey of a link: %v", err)
	}
}

func TestKeyRedacted(t *testing.T) {
	k := &Key{b: new([KeySize]byte)}
	for i := range k.b {
		k.b[i] = 0xab
	}
	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("key", "k", k, "v", *k)
	js, err := json.Marshal(struct{ K *Key }{k})
	if err != nil {
		t.Fatal(err)
	}
	txt, _ := k.MarshalText()
	outs := []string{
		fmt.Sprint(k), fmt.Sprintf("%v %+v %#v %s %x %X %q %d", k, *k, k, k, k, *k, k, k),
		k.String(), k.GoString(), string(js), string(txt), logged.String(),
	}
	for _, out := range outs {
		if strings.Contains(strings.ToLower(out), "abab") || strings.Contains(out, "171") {
			t.Fatalf("output shows the key: %s", out)
		}
		if !strings.Contains(out, "redacted") {
			t.Fatalf("output is not the redacted form: %s", out)
		}
	}
}

// TestKeyInStructField prints a struct that holds a Key by value in an unexported field. fmt does not call the
// methods of such a field, so only the pointer keeps the bytes out of the output.
func TestKeyInStructField(t *testing.T) {
	k := &Key{b: new([KeySize]byte)}
	for i := range k.b {
		k.b[i] = 0xab
	}
	holder := struct{ k Key }{*k}
	for _, out := range []string{fmt.Sprintf("%v", holder), fmt.Sprintf("%+v", holder), fmt.Sprintf("%#v", holder)} {
		if strings.Contains(out, "171 171") || strings.Contains(out, "0xab, 0xab") {
			t.Fatalf("output shows the key: %s", out)
		}
	}
}

func TestCreateKeyRefusesZeros(t *testing.T) {
	saved := randRead
	randRead = func(b []byte) (int, error) { return len(b), nil }
	t.Cleanup(func() { randRead = saved })
	dir := t.TempDir()
	if err := CreateKey(filepath.Join(dir, KeyFileName)); !errors.Is(err, errZeroKey) {
		t.Fatalf("CreateKey: %v, want errZeroKey", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("CreateKey left %d files", len(entries))
	}
}

func TestReadKeyRefusesZeros(t *testing.T) {
	p := filepath.Join(t.TempDir(), KeyFileName)
	if err := os.WriteFile(p, make([]byte, KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadKey(p); !errors.Is(err, errZeroKey) {
		t.Fatalf("ReadKey: %v, want errZeroKey", err)
	}
}

func TestCreateKeyLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, KeyFileName)
	if err := CreateKey(p); err != nil {
		t.Fatal(err)
	}
	if err := CreateKey(p); !errors.Is(err, fs.ErrExist) || strings.Contains(err.Error(), dir) {
		t.Fatalf("second CreateKey: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("the folder holds %d files, want the key file", len(entries))
	}
}
