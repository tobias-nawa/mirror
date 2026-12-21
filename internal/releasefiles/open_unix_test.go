// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package releasefiles

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestFolderRefusesAPipeAndALink checks that --from refuses a named pipe at once instead of waiting for a writer,
// and a link even to a regular file.
func TestFolderRefusesAPipeAndALink(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Skipf("cannot create a named pipe: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plain"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("plain", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	f := Folder{Dir: dir}
	for _, name := range []string{"pipe", "link"} {
		done := make(chan error, 1)
		go func() {
			r, err := f.Open(context.Background(), name, 10)
			if err == nil {
				r.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s opened", name)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: Open waits", name)
		}
	}
	if os.Getuid() == 0 {
		return
	}
	if err := os.Chmod(filepath.Join(dir, "plain"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Open(context.Background(), "plain", 10); err == nil {
		t.Error("an unreadable file opened")
	}
}
