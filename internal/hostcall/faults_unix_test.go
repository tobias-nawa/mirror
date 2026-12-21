// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package hostcall

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckServerFolderDanglingLink checks the refusal of a socket folder that is a link to nothing: the start
// stops, and the advice names no path, since there is none to name.
func TestCheckServerFolderDanglingLink(t *testing.T) {
	_, base, _ := folderFixture(t)
	link := filepath.Join(base, "link")
	target := filepath.Join(base, "gone")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	err := serverCheck(link)
	var fe *FolderError
	if !errors.As(err, &fe) || !strings.Contains(fe.Reason, link+" is a symbolic link to "+target) ||
		!strings.Contains(fe.Fix, "the folder it points to") {
		t.Errorf("dangling link as the folder: %v", err)
	}
}
