# Terminal UI: database page

The database of this node and its newest backups. Concept: [operation on the host](../concepts/11-host-operation.md).
Migrations and the place of the backups are defined in issue #103
([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)).

## Normal

```text
 mirror   1 Status  2 Cluster  3 Updates  4 Database  5 Certs           running
 ------------------------------------------------------------------------------
 Database                                                             mirror.db
   size       1.4 GB
   schema     12           up to date
   disk       210 GB free

 Backups                                                                 7 kept
   2026-12-18 03:00     1.4 GB    command
   2026-12-17 03:00     1.4 GB    command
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
   2026-12-18 03:00     1.4 GB    command
   2026-12-17 03:00     1.4 GB    command
   and 5 more
```

## The newest backup is old

```text
 Backups                                                        ! newest 3 days
 ! 2026-12-15 03:00     1.4 GB    command
   2026-12-14 03:00     1.4 GB    command
   2026-12-06 10:12     1.3 GB    migration 12
   and 4 more
```

## Rows and keys

| Row or key | Value | Command |
|---|---|---|
| size | the size of the database file | `mirror database status` (issue #103) |
| schema | the number of the newest applied migration; `<n> pending` when a migration waits | `mirror database status` |
| disk | free space on the volume of the database, where the backups are written | `mirror status` |
| Backups | newest first: time, size, and why it was written (`command` or `migration <n>`) | `mirror backup list` |
| `b` | write a backup now | `mirror backup create` |

A restore has no key: mirror must be stopped for it (`mirror backup restore`). When the age of the newest backup
counts as old is [open decision 5](../concepts/11-host-operation.md#5-backups-on-a-schedule) and issue #109.
