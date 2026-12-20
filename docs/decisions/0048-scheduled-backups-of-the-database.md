# 0048: mirror backs up its database on a schedule, by default once a day

## Context

mirror writes a backup of the database before a migration
([decision 0030](0030-migrations-at-start-after-a-backup.md)). The database also holds the audit log
([decision 0027](0027-audit-log-in-the-database.md)), the users, the tokens, and the hash records. A broken
database or a wrong change without a recent backup loses them.

Alternatives considered:

- The operating system runs `mirror backup create` on a schedule. No timer in mirror, but each system needs its own
  schedule (a systemd timer, a launchd job, a scheduled task) and an account that may open the local socket. A host
  without that setup has no backups but the ones before migrations, and mirror cannot tell a missed backup from one
  that was never planned.
- A setting in mirror with a default. One place for the schedule, visible in `mirror config show`, and mirror knows
  when a backup is overdue. One more job in the service, and the copies need disk next to the database.

## Decision

Decision: mirror writes a backup of its database every `database.backup_interval`, `"1d"` by default, and keeps
`database.backups_kept`, 7 by default, because every installation then has a recent way back without further setup,
and mirror can raise an alert when a backup failed or is overdue.

- A backup is a copy made through the encrypting layer of the database, encrypted with the same key, next to the
  database.
- `mirror backup create` writes one at once. The scheduled and the command backups share the count; the backups
  before a migration are kept apart.
- `"0"` turns the schedule off for an operator who backs up the volume another way.
- A backup is refused when the volume has less free space than twice the size of the database.

## Consequences

- The disk next to the database holds up to 7 more copies of it by default.
- The alerts `backup-failed` and `backup-old` (issue #109) have a schedule to check against.
- The backups are on the same volume as the database. A copy on another machine, and a key file kept apart from it,
  stay the task of the operator.
- The keys get their rows in the config reference with the code. Details: `docs/concepts/11-host-operation.md`.

## Status

Accepted.
