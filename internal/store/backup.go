// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
// (issue #24). Backups are never deleted by mirror.
//
// TODO(#103): keep a set number of backups, as decision 0030 asks, once the concept names the number.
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
	return nil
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
