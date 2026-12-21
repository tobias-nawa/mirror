// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestReadLimitedFIFO checks that a FIFO in place of a TLS or CA file is refused at once: an open that waits for a
// writer would stop a start, and a reload while it holds the reload lock.
func TestReadLimitedFIFO(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "fifo.crt")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readLimited(p, 10, false)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "fifo.crt: the path is not a regular file") {
			t.Errorf("readLimited = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readLimited waits for a writer of the FIFO")
	}
}
