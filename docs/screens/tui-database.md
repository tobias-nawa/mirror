# Terminal UI: database page

The database of this node and its newest backups. Concept: [operation on the host](../concepts/11-host-operation.md).
The backups are written on a schedule, by `mirror backup create`, and before a migration
([backups](../concepts/11-host-operation.md#backups),
[decision 0048](../decisions/0048-scheduled-backups-of-the-database.md)).
Migrations are defined in issue #103 ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)).

## Normal

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Database                                                             mirror.db
   size       1.4 GB
   schema     12           up to date
   disk       210 GB free

 Backups                                                                 7 kept
   2026-12-18 03:00     1.4 GB    scheduled
   2026-12-17 14:20     1.4 GB    command
   2026-12-06 10:12     1.3 GB    migration 12
   and 4 more
 ------------------------------------------------------------------------------
 [mirror-1]                          b back up now   1-5 page   ? help   q quit
```

## A backup runs

One row with a bar. The key `b` leaves the footer until the backup is done.

```text
 Backups                                                                 7 kept
   running    ########............   40%
   2026-12-18 03:00     1.4 GB    scheduled
   2026-12-17 14:20     1.4 GB    command
   and 5 more
```

## The newest backup is old

```text
 Backups                                                        ! newest 3 days
 ! 2026-12-15 03:00     1.4 GB    scheduled
   2026-12-14 03:00     1.4 GB    scheduled
   2026-12-06 10:12     1.3 GB    migration 12
   and 4 more
```

## Rows and keys

| Row or key | Value | Command |
|---|---|---|
| size | the size of the database file | `mirror database status` (issue #103) |
| schema | the number of the newest applied migration; `<n> pending` when a migration waits | `mirror database status` |
| disk | free space on the volume of the database, where the backups are written | `mirror status` |
| Backups | newest first: time, size, and why it was written (`scheduled`, `command`, or `migration <n>`) | `mirror backup list` |
| `b` | write a backup now | `mirror backup create` |

A restore has no key: mirror must be stopped for it (`mirror backup restore`). The newest backup counts as old, with
`!` and the alert `backup-old`, when it is older than twice `database.backup_interval`. With the schedule off the note
of the section is `schedule off`.
