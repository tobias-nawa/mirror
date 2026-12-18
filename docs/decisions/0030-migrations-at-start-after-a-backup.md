# 0030: Database migrations run at start, forward only, after a backup

## Context

The schema of the database changes between versions of mirror ([decision 0003](0003-sqlite-encrypted-store.md)). An
upgrade must not lose data, and a failed upgrade must leave an installation that can go back. The same holds for the
layout of the storage folder.

Alternatives considered:

- Migrations run only by a command, and mirror refuses to start until an operator ran it. More control, and one
  more step at every upgrade that is easy to forget on a machine without an operator at hand.
- Down migrations that undo a change. They are rarely run before the day they are needed, and a down migration that
  drops a column loses the data in it.
- A third-party migration tool. It adds a dependency for a short loop over numbered files
  ([decision 0001](0001-go-static-binary-few-dependencies.md)).

## Decision

Decision: mirror applies pending migrations at start, forward only, after it wrote a backup of the database, with a
runner of our own on the standard library, because an upgrade is then one step, and the backup is a way back that
works for every kind of change.

- A migration is a numbered file inside the binary. Migrations run in order, each in one transaction.
- A table records, for each applied migration, its number, a hash of its file, the time, and the version of mirror.
- A released migration file never changes. mirror refuses to start when the hash of an applied migration differs
  from the file in the binary.
- Before the first pending migration runs, mirror writes a copy of the database, encrypted with the same key, and
  keeps a set number of copies.
- A failed backup, a failed migration, or a database that is newer than the binary stops the start with a reason. A
  failed migration leaves the database as it was.
- A setting turns the automatic run off. mirror then refuses to start while a migration is pending, and a command
  applies them. Another command shows the state.
- No migration deletes or rewrites an entry of the audit log.

## Consequences

- An upgrade is: replace the binary and start it. A downgrade is: stop mirror, restore the backup, and start the
  old binary. Changes made after the upgrade are lost in a downgrade.
- The runner and every migration are tested against a database of every earlier release.
- A gate refuses a pull request that edits a migration file that is on `main`.
- The backups need disk space next to the database, and each one is as secret as the database.
- A change of the layout of the storage folder follows the same rules, with a version marker in the folder.

## Status

Accepted.
