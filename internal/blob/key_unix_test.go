// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package blob

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

func TestReadKeyRefusesOpenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), KeyFileName)
	if err := CreateKey(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadKey(path); !errors.Is(err, fileperm.ErrNotPrivate) {
		t.Fatalf("ReadKey of a file open to others: %v", err)
	}
}

func TestReadKeyRefusesFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), KeyFileName)
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("cannot create a FIFO here: %v", err)
	}
	if _, err := ReadKey(path); err == nil {
		t.Fatal("ReadKey of a FIFO")
	}
}
