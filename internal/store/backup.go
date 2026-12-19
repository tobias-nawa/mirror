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
	"strings"
	"time"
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
// (issue #24). Then only the newest keepBackups backups stay.
func (s *Store) backup(ctx context.Context, from int) error {
	target := backupPath(s.path, from, time.Now())
	name := filepath.Base(target)
	// The file exists before SQLite writes it, so it has mode 0600 from the start. VACUUM INTO accepts an empty file
	// (https://www.sqlite.org/lang_vacuum.html#vacuuminto).
	f, err := os.OpenFile(target, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("backup %s before the migration: %w; no migration ran", name, pathless(err))
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("backup %s before the migration: %w; no migration ran", name, pathless(err))
	}
	if err := s.writeBackup(ctx, target); err != nil {
		// A partial copy is no backup; the next start writes a new one.
		return errors.Join(fmt.Errorf("backup %s before the migration: %w; no migration ran", name, err),
			pathless(os.Remove(target)))
	}
	if err := pruneBackups(s.path, keepBackups); err != nil {
		return fmt.Errorf("remove old backups of %s: %w; no migration ran", s.name, err)
	}
	return nil
}

// keepBackups is how many backups of the database stay, so the way back covers the last three upgrades and the
// disk holds three copies of the database at most.
//
// TODO(#103): make the number a setting.
const keepBackups = 3

// pruneBackups removes every backup of the database at path but the newest keep. It touches only files whose names
// backupPath would write, and orders them by the time in the name.
func pruneBackups(path string, keep int) error {
	dir, base := filepath.Split(path)
	entries, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return pathless(err)
	}
	var names []string
	for _, e := range entries {
		if _, ok := backupTime(base, e.Name()); ok && e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	if len(names) <= keep {
		return nil
	}
	slices.SortFunc(names, func(a, b string) int {
		ta, _ := backupTime(base, a)
		tb, _ := backupTime(base, b)
		return ta.Compare(tb)
	})
	var errs []error
	for _, n := range names[:len(names)-keep] {
		errs = append(errs, pathless(os.Remove(filepath.Join(dir, n))))
	}
	return errors.Join(errs...)
}

// backupTime reads the time from the name of a backup of the database file base, as backupPath writes it.
func backupTime(base, name string) (time.Time, bool) {
	rest, ok := strings.CutPrefix(name, base+".schema-")
	if !ok {
		return time.Time{}, false
	}
	rest, ok = strings.CutSuffix(rest, ".backup")
	if !ok {
		return time.Time{}, false
	}
	version, stamp, ok := strings.Cut(rest, ".")
	if !ok || version == "" || strings.Trim(version, "0123456789") != "" {
		return time.Time{}, false
	}
	t, err := time.Parse(backupTimeFormat, stamp)
	return t, err == nil
}

func (s *Store) writeBackup(ctx context.Context, target string) error {
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", target); err != nil {
		return err
	}
	// VACUUM INTO does not sync the copy to disk (https://www.sqlite.org/lang_vacuum.html#vacuuminto), and the
	// migration that follows is synced. Without this the backup could be lost in a power failure while the
	// migrated database stays.
	f, err := os.OpenFile(target, os.O_RDWR, 0)
	if err != nil {
		return pathless(err)
	}
	if err := f.Sync(); err != nil {
		return errors.Join(pathless(err), f.Close())
	}
	if err := f.Close(); err != nil {
		return pathless(err)
	}
	return syncDir(filepath.Dir(target))
}
