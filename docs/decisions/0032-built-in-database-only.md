# 0032: The built-in database is the only database

## Context

mirror stores metadata, users, policies, and the hash records that protect against changed packages.
[Decision 0003](0003-sqlite-encrypted-store.md) chose SQLite through a pure Go driver with an encrypted file, and it
kept the `store` interface so that an external database server could be added later.

An installation of mirror is meant to work by starting one program, with nothing to install beside it. That holds
for one node and for several nodes that work together.

Alternatives considered:

- Keep an external database server as a later option. Every store operation would be written and tested for two
  databases, the driver would be one more dependency ([0001](0001-go-static-binary-few-dependencies.md)), and the
  operator's database server would become part of what protects the hash records and the tokens.
- A self-built file store on the standard library. Rejected as in 0003: search, locking, crash safety, and
  migrations would be security-critical code of our own.

## Decision

Decision: mirror stores its state only in the built-in SQLite database with an encrypted file, on one node and on
several, because an installation then needs nothing beside the one program, and there is one database to write,
test, and secure.

- Candidate driver: `modernc.org/sqlite`, with its `vfs/xts` package for the encrypted file. The driver and its
  encryption package are a candidate, not a verified choice: re-check their current documentation before building,
  and follow the dependency steps in 0001.
- The key lives in a separate file with mode 0600.
- Secrets in the database are additionally encrypted per field with AES-GCM from the standard library.
- All access goes through a `store` interface built on `database/sql`. The interface keeps SQL in one package. It
  is not a way to add a second database.

## Consequences

- The `store` interface is the only place that knows about SQL.
- No setting names a database server, and no driver for one becomes a dependency.
- An operator who runs a database server cannot use it for mirror. Backups of the database are made by mirror
  ([decision 0030](0030-migrations-at-start-after-a-backup.md)).
- When several nodes work together, each node has its own database file and its own key. The nodes carry the
  shared state between themselves; a design for several nodes cannot rely on a shared database server.
- A lost key file means the database cannot be read, so the installer and the docs must treat the key as a backup
  item.
- This record replaces decision 0003.

## Status

Accepted.
