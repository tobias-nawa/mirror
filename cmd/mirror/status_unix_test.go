// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServeRefusesAnOpenSocketFolder(t *testing.T) {
	t.Parallel()
	open := filepath.Join(filepath.Dir(socketDir(t)), "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	path := testConfig(t, root, fmt.Sprintf("\n[host]\nsocket_dir = %q\n", filepath.Join(open, "run")))
	var stderr syncBuffer
	code := serve(context.Background(), path, &stderr, startOptions{feed: notListed{}, anyPort: true,
		feedClient: offline{}})
	if code != exitFail || !strings.Contains(stderr.String(), open+" can be written by other accounts") {
		t.Errorf("serve = %d:\n%s", code, stderr.String())
	}
}
