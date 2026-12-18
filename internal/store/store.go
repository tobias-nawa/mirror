// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package store holds mirror's state in one SQLite database file that is encrypted with a key from a separate key
// file (decision 0032, decision 0041).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"modernc.org/sqlite"
	"modernc.org/sqlite/vfs/xts"
)

// ErrWrongKey means the key file does not hold the key of the database file.
var ErrWrongKey = errors.New("the key does not open the database")

// applicationID marks a database file as mirror's, in the header field that SQLite reserves for this
// (https://www.sqlite.org/fileformat.html#application_id). The value is the ASCII bytes "mirr".
const applicationID = 0x6d697272

// busyTimeout is how long a statement waits for the lock of another connection. A commit takes 20 to 30 ms (issue
// #24), so 5 s is far above a normal wait, and a statement that waits longer fails instead of hanging.
const busyTimeout = 5 * time.Second

// checkTimeout bounds the queries that Open runs to check the database.
const checkTimeout = 30 * time.Second

// sqliteNotADB is the result code of SQLite for a file that is not a database (https://www.sqlite.org/rescode.html#notadb).
// The encrypting VFS returns it for a database file that the key does not decrypt.
const sqliteNotADB = 26

// Store is an open database. It is safe for use by several goroutines.
type Store struct {
	db  *sql.DB
	vfs io.Closer
}

// Open opens the encrypted database at path, or creates it, with the key in keyFile. It refuses a key file that is
// not a regular file of 32 bytes or that others can read, and a database that the key does not open.
func Open(path, keyFile string) (*Store, error) {
	if strings.ContainsRune(path, '?') {
		// The driver takes everything after the first '?' of a file name as parameters.
		return nil, fmt.Errorf("database file %s: the name contains '?'; choose a path without it", filepath.Base(path))
	}
	key, err := readKey(keyFile)
	if err != nil {
		return nil, err
	}
	name, vfs, err := xts.Register("", key)
	clear(key)
	if err != nil {
		return nil, fmt.Errorf("register the encrypting file layer: %w", err)
	}
	if err := createFile(path); err != nil {
		return nil, errors.Join(err, vfs.Close())
	}
	db, err := sql.Open("sqlite", dsn(path, name))
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open database file %s: %w", filepath.Base(path), err), vfs.Close())
	}
	s := &Store{db: db, vfs: vfs}
	if err := s.check(filepath.Base(path)); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

// dsn names the database file and the encrypting VFS. The settings apply to every connection of the pool:
//   - journal_mode DELETE, because the encrypting VFS has no write-ahead log
//     (https://pkg.go.dev/modernc.org/sqlite/vfs/xts#hdr-What_it_does_not_do);
//   - foreign_keys, which SQLite turns off by default (https://www.sqlite.org/foreignkeys.html#fk_enable);
//   - defensive mode, which turns off the statements that can corrupt the file on purpose
//     (https://www.sqlite.org/c3ref/c_dbconfig_defensive.html).
func dsn(path, vfsName string) string {
	return path + "?vfs=" + vfsName +
		"&_journal_mode=DELETE&_foreign_keys=1&_defensive=1" +
		fmt.Sprintf("&_busy_timeout=%d", busyTimeout.Milliseconds())
}

// createFile creates a missing database file with mode 0600 before SQLite opens it. The SQLite file layer gives its
// journal files the mode of the database file.
func createFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("create database file %s: %w", filepath.Base(path), pathless(err))
	}
	return f.Close()
}

// check proves that the key opens the database and that the database is mirror's. A new, empty file gets the
// application id at once: the encrypting VFS accepts any key for an empty file, and the first write fixes the key.
func (s *Store) check(name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	var id, pages int64
	err := s.db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&id)
	if err == nil {
		err = s.db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages)
	}
	var e *sqlite.Error
	if errors.As(err, &e) && e.Code()&0xff == sqliteNotADB {
		return fmt.Errorf("database file %s: %w; use the key file it was created with", name, ErrWrongKey)
	}
	if err != nil {
		return fmt.Errorf("database file %s: %w", name, err)
	}
	switch {
	case pages == 0:
		if _, err := s.db.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", applicationID)); err != nil {
			return fmt.Errorf("database file %s: write the header: %w", name, err)
		}
	case id != applicationID:
		return fmt.Errorf("database file %s: the key opens it, but it is not a mirror database (application id %d)",
			name, id)
	}
	return nil
}

// Close closes the database and then removes the key from the process.
func (s *Store) Close() error {
	dbErr := s.db.Close()
	// The VFS refuses to close while a file is open through it, so it closes after the database.
	return errors.Join(dbErr, s.vfs.Close())
}
