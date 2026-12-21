// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/fileperm"
	"github.com/tobias-nawa/mirror/internal/store/privatefile"
)

// backupTimeFormat names a backup by the UTC time it was written. Nanoseconds keep two attempts within one second
// apart.
const backupTimeFormat = "20060102T150405.000000000Z"

// backupPath is the backup of the database at path, written before a migration from schema version from:
// mirror.db.schema-1.20261219T103000.000000000Z.backup, next to the database.
func backupPath(path string, from int, at time.Time) string {
	return fmt.Sprintf("%s.schema-%d.%s.backup", path, from, at.UTC().Format(backupTimeFormat))
}

// backup writes a copy of the database next to it, before the first pending migration (decision 0030). SQLite
// writes the copy with VACUUM INTO through the encrypting VFS of the database, so the copy is encrypted with the
// same key. No code opens the database file itself: closing such a handle would drop the locks of the process
// (issue #24). It returns the path of the backup.
func (s *Store) backup(ctx context.Context, from int) (string, error) {
	target := backupPath(s.path, from, time.Now())
	name := filepath.Base(target)
	// The file exists before SQLite writes it, so it is private from the start: mode 0600, or on Windows an access
	// list for the user mirror runs as, SYSTEM, and Administrators. VACUUM INTO accepts an empty file
	// (https://www.sqlite.org/lang_vacuum.html#vacuuminto).
	f, err := fileperm.Create(target)
	if err != nil {
		return "", fmt.Errorf("backup %s before the migration: %w; no migration ran", name, privatefile.Pathless(err))
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("backup %s before the migration: %w; no migration ran", name, privatefile.Pathless(err))
	}
	if err := s.writeBackup(ctx, target); err != nil {
		// A partial copy is no backup; the next start writes a new one.
		return "", errors.Join(fmt.Errorf("backup %s before the migration: %w; no migration ran", name, err),
			privatefile.Pathless(os.Remove(target)))
	}
	return target, nil
}

// keepBackups is how many backups of the database stay, so the way back covers the last three upgrades and the
// disk holds three copies of the database at most.
//
// TODO(#103): make the number a setting.
const keepBackups = 3

// pruneBackups removes the backups of the database at path but fresh, the backup just written, and the newest
// keep-1 others. It runs after the migrations succeeded, so a failed start keeps every backup. It touches only files
// whose names backupPath would write, and orders them by schema version, then time: a clock that was set back does
// not make an old backup look new.
func pruneBackups(path, fresh string, keep int) error {
	dir, base := filepath.Split(path)
	entries, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return privatefile.Pathless(err)
	}
	var found []backupName
	for _, e := range entries {
		if b, ok := parseBackupName(base, e.Name()); ok && e.Type().IsRegular() && e.Name() != filepath.Base(fresh) {
			found = append(found, b)
		}
	}
	if len(found) < keep {
		return nil
	}
	slices.SortFunc(found, func(a, b backupName) int {
		if a.version != b.version {
			return a.version - b.version
		}
		return a.time.Compare(b.time)
	})
	var errs []error
	for _, b := range found[:len(found)-(keep-1)] {
		errs = append(errs, privatefile.Pathless(os.Remove(filepath.Join(dir, b.name))))
	}
	return errors.Join(errs...)
}

// backupName is the name of a backup with the schema version and the time it holds.
type backupName struct {
	name    string
	version int
	time    time.Time
}

// maxBackupVersion bounds the schema version in a backup name, so the number fits an int on every platform.
const maxBackupVersion = 1 << 30

// parseBackupName reads a backup of the database file base from its name, as backupPath writes it.
func parseBackupName(base, name string) (backupName, bool) {
	rest, ok := strings.CutPrefix(name, base+".schema-")
	if !ok {
		return backupName{}, false
	}
	rest, ok = strings.CutSuffix(rest, ".backup")
	if !ok {
		return backupName{}, false
	}
	digits, stamp, ok := strings.Cut(rest, ".")
	if !ok || digits == "" || strings.Trim(digits, "0123456789") != "" {
		return backupName{}, false
	}
	version, err := strconv.Atoi(digits)
	if err != nil || version > maxBackupVersion {
		return backupName{}, false
	}
	t, err := time.Parse(backupTimeFormat, stamp)
	return backupName{name: name, version: version, time: t}, err == nil
}

func (s *Store) writeBackup(ctx context.Context, target string) error {
	// The copy reads the whole database under a read lock, and a commit waits for that lock. In the turn of the
	// writes, the writes of this process wait for the copy in Go, not in the busy timeout of SQLite.
	if err := s.execWrite(ctx, "VACUUM INTO ?", target); err != nil {
		return err
	}
	// VACUUM INTO does not sync the copy to disk (https://www.sqlite.org/lang_vacuum.html#vacuuminto), and the
	// migration that follows is synced. Without this the backup could be lost in a power failure while the
	// migrated database stays.
	f, err := os.OpenFile(target, os.O_RDWR, 0)
	if err != nil {
		return privatefile.Pathless(err)
	}
	if err := f.Sync(); err != nil {
		return errors.Join(privatefile.Pathless(err), f.Close())
	}
	if err := f.Close(); err != nil {
		return privatefile.Pathless(err)
	}
	return privatefile.SyncDir(filepath.Dir(target))
}
