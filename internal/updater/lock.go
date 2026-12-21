// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updater

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/release"
)

// lockName is the file next to the config file that one run of mirror update holds: a second run could otherwise
// move the unchecked or half written program of the first into place.
const lockName = "update.lock"

// maxLock is more than the line that lock writes.
const maxLock = 256

// lock creates the lock file, or refuses while it exists. A lock left by a run that stopped is never taken over: the
// message names it, and a person removes it. unlock removes the file again.
func (u *run) lock() (unlock func(), code int) {
	p := u.m.Host.Real(u.l.ConfigFolderFile(lockName))
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil, u.failf("the lock %s exists (%s). Another mirror update runs, or one stopped before it removed "+
			"the lock. When no mirror update runs, remove the file and run it again. Nothing was changed.", p,
			lockOwner(p))
	}
	if err != nil {
		return nil, u.failf("cannot create the lock: %v. Nothing was changed.", err)
	}
	_, err = fmt.Fprintf(f, "pid %d, started %s\n", os.Getpid(), u.c.now().UTC().Format(time.RFC3339))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, u.failf("cannot write the lock: %v. Nothing was changed.", errors.Join(err, os.Remove(p)))
	}
	return func() {
		if err := os.Remove(p); err != nil {
			fmt.Fprintf(u.errw, "mirror update: cannot remove the lock: %v. Remove it by hand.\n", err)
		}
	}, -1
}

// lockOwner returns the line of the lock file, cut and made printable, or why it cannot be read.
func lockOwner(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return "unreadable: " + err.Error()
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxLock))
	if err != nil {
		return "unreadable: " + err.Error()
	}
	return printable(strings.TrimSpace(string(b)))
}

// dbFolder returns the folder of the database file in the path form of the installed system, where the way back
// looks for a backup.
func (u *run) dbFolder() (string, error) {
	db := u.settings.Database
	if u.m.GOOS == "windows" {
		if !filepath.IsAbs(db) {
			return "", fmt.Errorf("the database file %q has no full path", printable(db))
		}
		return filepath.Dir(db), nil
	}
	if !path.IsAbs(db) {
		return "", fmt.Errorf("the database file %q has no full path", printable(db))
	}
	return path.Dir(db), nil
}

// updatedPath is the file updated in the data folder of the installation, where the new version reads it. Only
// there: the folder of the database file may lie below the data folder, where the service could put a link in its
// place. The data folder itself has a parent that only root changes, find refuses it as a link, and the write
// creates the file with O_EXCL, which never follows a link in the last part.
func (u *run) updatedPath() string {
	return u.l.DataFile(release.UpdatedFile)
}
