# 0027: The audit log is a table in the database

## Context

The audit log records who pulled what and who changed what. It is append only, and an entry for a served file is
written before the first byte is sent.

Alternatives considered:

- An append-only file next to the database. It survives a lost database, but it needs its own encryption and its
  own search, and a change and its entry could not be written together.

## Decision

Decision: the audit log is a table in the encrypted database, because a change and its entry are then one
transaction, the entries are encrypted like the rest, and they can be searched after an incident.

- The code offers no function that changes or deletes an entry, and no cleanup run touches the table.
- The export of the audit log is the protection against a lost database.

## Consequences

- Every served file is one write to the database. The store has to commit the entries of requests that run at the
  same time together, or pulls get slow.
- The table grows without bound. How long entries are kept and how they are exported is follow-up work.
- Whoever holds the database key and the file can change entries. Detecting that needs the export.

## Status

Accepted.
