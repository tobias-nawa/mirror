// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package config

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestSecretFIFODoesNotBlock names a FIFO as the secret file. An open that waits for a writer would stop the check
// for good, and a check by path before the open could be passed with a regular file that is swapped afterwards.
func TestSecretFIFODoesNotBlock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip("cannot create a FIFO:", err)
	}
	done := make(chan string, 1)
	go func() { done <- secretContent(p) }()
	select {
	case msg := <-done:
		if msg != "the path is not a regular file. Name a file." {
			t.Errorf("secretContent = %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("secretContent waits for a writer of the FIFO")
	}
}
