// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package store holds mirror's state in one SQLite database file that is encrypted with a key from a separate key
// file (decision 0032, decision 0041).
//
// Hash records and publish times do not depend on the upstream: one name and version of a package type has one set
// of bytes and one publish time across every mirror of that type. A mirror whose upstream serves other bytes under
// that name and version is blocked with hash-mismatch.
package store

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

// busyTimeout is how long a statement waits for the lock of another connection. Writes of this process take their
// turn first (see takeWriteTurn), so they wait here mostly for reads and for other processes. A commit takes 20 to
// 30 ms (issue #24), so 5 s is far above a normal wait, and a statement that waits longer fails instead of hanging.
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

// sqliteBusy is the result code of SQLite for a lock that another connection holds past the busy timeout
// (https://www.sqlite.org/rescode.html#busy).
const sqliteBusy = 5

// Store is an open database. It is safe for use by several goroutines.
type Store struct {
	db pool
	// write is the turn of the writes of this process: every write takes it before it begins (see takeWriteTurn).
	write *writeTurn
	vfs   io.Closer
	// seal encrypts secret fields (decision 0032).
	seal cipher.AEAD
	// path is the database file, for the backup next to it; name is its base name, for errors.
	path, name string
	// entryChanges is the count of changes of the deny and allow entries this store saw last (see EntryChanges).
	entryChanges atomic.Int64
}

// Options are the settings of Open.
type Options struct {
	// Version is the version of mirror. It is recorded with each migration that Open applies. It must not be empty.
	Version string
	// ManualMigration is database.migrate_at_start = false: Open then refuses a database with a pending migration
	// and names the command that applies them. By default Open applies them after a backup (decision 0030).
	ManualMigration bool
}

// Open opens the encrypted database at path, or creates it, with the key in keyFile, and brings its schema to the
// version of this mirror. It refuses a key file that is not a regular file of 32 bytes or that others can read, a
// database file that others can read or change, a database that the key does not open, a database that is newer
// than this mirror or whose applied migrations were changed, a database that lacks a trigger that keeps records
// from change, and, with opts.ManualMigration, a database with a pending migration.
func Open(path, keyFile string, opts Options) (*Store, error) {
	if opts.Version == "" {
		return nil, errors.New("open the database: the version of mirror is empty")
	}
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		return nil, err
	}
	s, err := open(path, keyFile)
	if err != nil {
		return nil, err
	}
	// No time limit: the backup and a migration take as long as the database is large, and a limit would stop
	// every start of a large database.
	if err := s.migrate(context.Background(), ms, opts); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	if err := s.checkGuards(ctx, ms); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	if err := s.loadEntryChanges(ctx); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

// open opens the database and checks the key, without a migration.
func open(path, keyFile string) (*Store, error) {
	if strings.ContainsRune(path, '?') {
		// The driver takes everything after the first '?' of a file name as parameters.
		return nil, fmt.Errorf("database file %s: the name contains '?'; choose a path without it", filepath.Base(path))
	}
	key, err := readKey(keyFile)
	if err != nil {
		return nil, err
	}
	seal, err := newFieldSealer(key)
	if err != nil {
		clear(key)
		return nil, err
	}
	name, vfs, err := registerVFS(key)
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
	turn := newWriteTurn()
	s := &Store{db: pool{writable: db, turn: turn}, write: turn, vfs: vfs, seal: seal, path: path,
		name: filepath.Base(path)}
	if err := s.check(s.name); err != nil {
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
// gives its journal files the mode of the database file. On Windows a journal file and a backup get the access list
// that they inherit from their folder, so a missing folder of the database is created private, with its parents.
// An existing folder must be private as well: another account that may write there could swap a journal file.
func createFile(path string) error {
	if err := privateDir(path); err != nil {
		return err
	}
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
		if err := s.execWrite(ctx, fmt.Sprintf("PRAGMA application_id = %d", applicationID)); err != nil {
			return fmt.Errorf("database file %s: write the header: %w", name, err)
		}
	case id != applicationID:
		return fmt.Errorf("database file %s: the key opens it, but it is not a mirror database (application id %d)",
			name, id)
	}
	return nil
}

// vfsMu lets one store at a time register or remove its encrypting VFS. xts.Register copies the VFS of the system
// without the lock of SQLite, while the registration or the removal of another VFS changes the link of that VFS to
// the next one in the list of SQLite (Register in vfs/xts/shim.go of modernc.org/sqlite v1.64.0). Two stores that
// open or close at the same time would race on it.
var vfsMu sync.Mutex

// registerVFS registers an encrypting VFS with key and returns its name and the closer that removes it.
func registerVFS(key []byte) (string, io.Closer, error) {
	vfsMu.Lock()
	defer vfsMu.Unlock()
	name, vfs, err := xts.Register("", key)
	if err != nil {
		return "", nil, err
	}
	return name, lockedVFS{vfs}, nil
}

// lockedVFS removes its VFS with vfsMu held.
type lockedVFS struct{ vfs io.Closer }

func (v lockedVFS) Close() error {
	vfsMu.Lock()
	defer vfsMu.Unlock()
	return v.vfs.Close()
}

// Ping reports whether the database answers. It fails after Close.
func (s *Store) Ping(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("database file %s: %w", s.name, err)
	}
	return nil
}

// closeWait bounds how long Close waits for a connection that is still in use, such as by a read of another
// goroutine or by a read transaction that database/sql rolls back in a goroutine of its own after its context ended
// (Tx.awaitDone). DB.Close closes only idle connections and leaves the others to close when they are released. A
// rollback waits for no lock, so the busy timeout is far above it.
const closeWait = busyTimeout

// closePoll is how often Close looks whether the last connection closed.
const closePoll = 5 * time.Millisecond

// Close closes the database and then removes the key from the process.
func (s *Store) Close() error {
	dbErr := s.db.Close()
	// The VFS refuses to close while a file is open through it, so it closes after the last connection.
	for deadline := time.Now().Add(closeWait); s.db.Stats().OpenConnections > 0 && time.Now().Before(deadline); {
		time.Sleep(closePoll)
	}
	return errors.Join(dbErr, s.vfs.Close())
}

// privateDir creates the folder of the database file at path when it is missing, and checks its rights on an open
// handle: mode 0700 on Linux and macOS, and on Windows an access list for the user mirror runs as, SYSTEM, and
// Administrators that new files in the folder inherit.
func privateDir(path string) error {
	name := filepath.Base(path)
	dir := filepath.Dir(path)
	// The folder is named in full: the operator chose it, and the fix is a command on that folder. Its parents are
	// not checked; a missing one is created private.
	if err := fileperm.MkdirAll(dir); err != nil {
		return fmt.Errorf("create the folder %s of database file %s: %w", dir, name, pathless(err))
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open the folder %s of database file %s: %w", dir, name, pathless(err))
	}
	defer func() { _ = d.Close() }()
	if err := fileperm.CheckDir(d); err != nil {
		return fmt.Errorf("folder %s of database file %s: %w", dir, name, err)
	}
	return nil
}
