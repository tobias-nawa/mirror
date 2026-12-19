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

	"github.com/tobias-nawa/mirror/internal/fileperm"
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

// The connection pool. Without a write-ahead log, one connection writes at a time and a commit waits until no other
// connection reads (https://www.sqlite.org/lockingv3.html), so more connections add waiters on the lock, not
// throughput. Four let a few reads, such as those of the web UI and the API, run next to one write, and bound the
// memory: each connection has its own page cache of up to 2000 KiB
// (https://www.sqlite.org/pragma.html#pragma_cache_size). Idle connections stay open, because a new one reads the
// schema again, and close after five minutes, so an idle server gives the memory back.
const (
	maxConns        = 4
	connMaxIdleTime = 5 * time.Minute
)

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
// not a regular file of 32 bytes or that others can read, a database file that others can read or change, and a
// database that the key does not open.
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
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)
	db.SetConnMaxIdleTime(connMaxIdleTime)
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
//     (https://www.sqlite.org/c3ref/c_dbconfig_defensive.html);
//   - BEGIN IMMEDIATE, so that a transaction takes the write lock at its start and waits for the busy timeout. With
//     the default BEGIN DEFERRED, a transaction that reads and then writes fails at once with SQLITE_BUSY when
//     another one holds the write lock
//     (https://www.sqlite.org/lang_transaction.html#deferred_immediate_and_exclusive_transactions). The driver
//     still begins a transaction with sql.TxOptions.ReadOnly deferred, so it takes no write lock.
func dsn(path, vfsName string) string {
	return path + "?vfs=" + vfsName +
		"&_journal_mode=DELETE&_foreign_keys=1&_defensive=1&_txlock=immediate" +
		fmt.Sprintf("&_busy_timeout=%d", busyTimeout.Milliseconds())
}

// createFile creates a missing database file before SQLite opens it, with mode 0600 on Linux and macOS and an access
// list for the user mirror runs as, SYSTEM, and Administrators on Windows. It checks an existing one as the key file:
// a regular file that only the user mirror runs as can read or change. On Linux and macOS the SQLite file layer
// gives its journal files the mode of the database file.
func createFile(path string) error {
	f, err := fileperm.Create(path)
	if errors.Is(err, os.ErrExist) {
		f, _, err := openPrivate("database file", path)
		if err != nil {
			return err
		}
		return f.Close()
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
