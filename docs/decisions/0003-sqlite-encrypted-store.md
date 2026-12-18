# 0003: SQLite in pure Go with an encrypted database file

## Context

mirror stores metadata, users, policies, and the hash records that protect against changed packages. It needs search,
locking, crash safety, and schema migrations, and it must build with `CGO_ENABLED=0`
([0001](0001-go-static-binary-few-dependencies.md)).

## Decision

Decision: store state in SQLite through a pure Go driver, with the database file encrypted, because SQLite provides
search, locking, crash safety, and migrations without code of our own.

- Candidate driver: `modernc.org/sqlite`, with its `vfs/xts` package for the encrypted file.
- The key lives in a separate file with mode 0600.
- Secrets in the database are additionally encrypted per field with AES-GCM from the standard library.
- All access goes through a `store` interface built on `database/sql`, so that Postgres can be added later.

Re-check the driver's current documentation before building. The driver and its encryption package are a candidate,
not a verified choice, and adopting them still needs the dependency steps in 0001.

Alternative considered: a self-built file store on the standard library. Rejected, because search, locking, crash
safety, and migrations would be security-critical code of our own, with no path to a second backend.

## Consequences

- The `store` interface is the only place that knows about SQL.
- A lost key file means the database cannot be read, so the installer and the docs must treat the key as a backup item.
- Encryption of cached package files is a separate, open decision.

## Status

Superseded by [0032](0032-built-in-database-only.md).
