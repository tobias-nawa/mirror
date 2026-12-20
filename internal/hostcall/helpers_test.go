// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// safeDir returns a new empty folder whose parents pass the checks of the socket folder, with a short path. A
// temporary folder below /tmp fails them, because every account can write /tmp, and one on macOS lies below the
// link /var. The runtime folder of the user (XDG_RUNTIME_DIR) and the folder work/tmp of the repository come next.
func safeDir(t *testing.T, check func(string) error) string {
	t.Helper()
	var bases []string
	if d, err := filepath.EvalSymlinks(t.TempDir()); err == nil {
		bases = append(bases, d)
	}
	var parents []string
	if run := os.Getenv("XDG_RUNTIME_DIR"); run != "" {
		parents = append(parents, run)
	}
	if root := moduleRoot(); root != "" {
		work := filepath.Join(root, "work", "tmp")
		if err := os.MkdirAll(work, 0o700); err == nil {
			parents = append(parents, work)
		}
	}
	for _, p := range parents {
		if d, err := os.MkdirTemp(p, "s"); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(d) })
			bases = append(bases, d)
		}
	}
	var reasons []error
	for _, b := range bases {
		dir := filepath.Join(b, "run")
		if err := mkPrivate(t, dir, ""); err != nil {
			reasons = append(reasons, err)
			continue
		}
		// The limit of sun_path holds on Linux and macOS only; on Windows the long test names of the temp folder
		// would otherwise push every test to the fallback folders.
		if runtime.GOOS != "windows" && len(filepath.Join(dir, SocketName)) > 100 {
			reasons = append(reasons, errors.New(dir+" is too long"))
			continue
		}
		if err := check(dir); err != nil {
			reasons = append(reasons, err)
			continue
		}
		return dir
	}
	t.Fatalf("no folder passes the checks of the socket folder: %v", reasons)
	return ""
}

func moduleRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func serverCheck(dir string) error { return CheckServerFolder(dir, "") }
