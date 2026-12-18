// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// ownedInfo is a file of mode 0600 that belongs to uid.
type ownedInfo struct {
	fs.FileInfo
	uid uint32
}

func (o ownedInfo) Mode() fs.FileMode { return 0o600 }
func (o ownedInfo) Sys() any          { return &syscall.Stat_t{Uid: o.uid} }

type noOwnerInfo struct{ fs.FileInfo }

func (noOwnerInfo) Mode() fs.FileMode { return 0o600 }
func (noOwnerInfo) Sys() any          { return nil }

func TestPrivateModeChecksTheOwner(t *testing.T) {
	euid := os.Geteuid()
	if euid < 0 || euid >= 1<<31 {
		t.Skip("no user id")
	}
	if msg := privateMode(ownedInfo{uid: uint32(euid)}); msg != "" {
		t.Errorf("own file: %q", msg)
	}
	msg := privateMode(ownedInfo{uid: uint32(euid) + 1})
	if !strings.Contains(msg, "the file belongs to another user.") || !strings.Contains(msg, "sudo -u mirror") {
		t.Errorf("file of another user: %q", msg)
	}
	if msg := privateMode(noOwnerInfo{}); !strings.Contains(msg, "the owner of the file cannot be read.") {
		t.Errorf("file without an owner: %q", msg)
	}
}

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
