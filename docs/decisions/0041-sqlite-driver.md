# 0041: The database driver is modernc.org/sqlite with its vfs/xts package

## Context

[Decision 0032](0032-built-in-database-only.md) keeps mirror's state in one SQLite database with an encrypted file,
and it named `modernc.org/sqlite` with its `vfs/xts` package as a candidate to verify. The driver must build with
`CGO_ENABLED=0` ([decision 0001](0001-go-static-binary-few-dependencies.md)), so every SQLite driver that links the C
library through cgo is out. The standard library has `database/sql` and no driver.

Alternatives considered:

- The same driver without its encrypting VFS, with the database on an encrypted disk of the operator. A copy of the
  file, such as a backup, would then be readable, and the protection would depend on each host.
- An encrypting VFS of our own on top of the driver. The file format, the journal handling, and the key check would
  be cryptographic code of our own on the commit path.

## Decision

Decision: mirror uses [`modernc.org/sqlite`](https://pkg.go.dev/modernc.org/sqlite) v1.64.0 and its package
[`vfs/xts`](https://pkg.go.dev/modernc.org/sqlite/vfs/xts) for the encrypted database file, because it is the SQLite
library translated to Go, it builds without cgo for every platform mirror ships, and its encryption covers the
database, the rollback journal, and the temporary files without code of ours.

Verified in the module source and the package documentation of v1.64.0, and with a test program built with
`CGO_ENABLED=0`:

- SQLite 3.54.1 inside. The test program builds for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64,
  windows/amd64, and windows/arm64.
- `xts.Register` takes a key of 32 bytes and returns the name of a VFS for the database name. The key is not part of
  the name that is passed to `database/sql`.
- The cipher is XTS-AES-256 as in IEEE Std 1619, with a data unit of 4096 bytes. The keys for data, journal, and the
  key check are derived from the 32-byte key with HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)).
- A wrong key fails every statement with `SQLITE_NOTADB` and changes no file. An empty database file accepts any
  key, so `store` writes the header of a new database at once.
- The VFS has no write-ahead log: `PRAGMA journal_mode=WAL` fails. mirror runs the database in journal mode
  `DELETE`.
- Every page size of SQLite works with it.
- A `*sql.DB` is safe for use by several goroutines. The driver hands one connection to one goroutine at a time.

The modules that end up in the binary (`go list -deps` for each platform):

| Module | Version | License | Platforms |
|---|---|---|---|
| `modernc.org/sqlite` | v1.64.0 | BSD-3-Clause; SQLite itself is public domain | all |
| `modernc.org/libc` | v1.80.1 | BSD-3-Clause; carries code under MIT and BSD-3-Clause | all |
| `modernc.org/mathutil` | v1.7.1 | BSD-3-Clause | all |
| `modernc.org/memory` | v1.12.1 | BSD-3-Clause | all |
| `golang.org/x/sys` | v0.49.0 | BSD-3-Clause | all |
| `github.com/dustin/go-humanize` | v1.1.0 | MIT | all |
| `github.com/remyoudompheng/bigfft` | v0.0.0-20230129092748-24d4a6f8daec | BSD-3-Clause | all |
| `github.com/google/uuid` | v1.6.0 | BSD-3-Clause | Linux, macOS |
| `github.com/mattn/go-isatty` | v0.0.24 | MIT | macOS, Windows |
| `github.com/ncruces/go-strftime` | v1.1.0 | MIT | macOS, Windows |

## Consequences

- Ten modules in `go.mod`, each with a license entry in [licenses.md](../contribute/licenses.md). No copyleft
  license is compiled in. `golang.org/x/sys` is the module of [decision 0025](0025-windows-acl-with-x-sys.md).
- The binary grows by about 7.3 MB on each platform.
- The encryption does not detect a change. Whoever can write the file can spoil 16 bytes at a time or put back an
  older copy of the file or of a part of it. The encryption protects a copy from being read, and no more
  ([concept 03](../concepts/03-security-defaults.md)).
- The cipher is deterministic: two copies of the file show which 16-byte blocks changed. One key is used for one
  database only. The sizes of the files and the times they change are visible.
- The key stays in the memory of the process while the database is open.
- A commit blocks every reader, and a reader blocks a commit, because there is no write-ahead log.
- `vfs/xts` is new in v1.64.0. An update of the driver is read like new code, and `modernc.org/libc` moves to the
  version that the driver's `go.mod` names, as its changelog requires.
- Only `internal/store` imports the driver ([concept 06](../concepts/06-architecture.md)).

## Status

Accepted.
