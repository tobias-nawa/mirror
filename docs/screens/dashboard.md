# dashboard

The start page of the admin web UI: active alerts, open requests, blocks, the feed, storage, and the version of
mirror. Planned design.

| | |
|---|---|
| Web UI | admin web UI, admin port 4477 only |
| Role | security admin and admin. Both see every line; `Add mirror` is for an admin only |
| Flow | [1. First start and setup](../concepts/02-user-flows.md#1-first-start-and-setup), step 9; the way into flows [4](../concepts/02-user-flows.md#4-a-version-is-blocked) and [5](../concepts/02-user-flows.md#5-incident-response) |
| Path | `/` on the admin port |
| Width | web screen, 100 columns at most |

Built so far: the active alerts with `Acknowledge`, the form that acknowledges them, and the version line. Not
built yet: the lines of requests, blocks, feed, mirrors, and storage, and the newer version of the daily check.
The button of the form reads `Acknowledge` without the count: the page runs no script that counts the checked
alerts.

## Normal

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

  Alerts 2
! hash-mismatch    npm-main  lodash 4.18.1                 2026-12-18 09:14 UTC   [ Acknowledge ]
  update-available 0.5.0 available                         2026-12-18 03:00 UTC

  Requests         2 open                                                           Exemptions >

  Blocks, 24 h     cooldown-active 41    deny-list 3    malware 1                    Audit log >

  Feed             read 11:00 UTC        max age 24 h

  Mirrors          6                     upstream-unavailable 0    dry run 1          Mirrors >

  Storage          31.2 GB of 50 GB      free disk 42%                               Storage >

  mirror           0.4.0                 0.5.0 available
```

## Empty, right after the setup

```text
  Alerts 0

  Requests         0 open

  Blocks, 24 h     0

! Feed             not read yet          every version blocked: feed-unavailable

  Mirrors          0                                                            [ Add mirror ]

  Storage          0 B of 50 GB          free disk 98%

  mirror           0.4.0
```

## Errors

```text
  Alerts 3
! feed-unavailable npm: feed 26 h old, max 24 h            2026-12-18 10:00 UTC
! storage-full     free disk 9.8%, min 10%                 2026-12-18 10:42 UTC
  upstream-unavailable pypi-html                           2026-12-18 11:48 UTC

  Requests         2 open                                                           Exemptions >

  Blocks, 24 h     feed-unavailable 212  cooldown-active 41                         Audit log >

! Feed             read 2026-12-17 10:00 UTC, 26 h ago     max age 24 h

  Mirrors          6                     upstream-unavailable 1    dry run 1          Mirrors >

! Storage          50 GB of 50 GB        free disk 9.8%, min 10%                     Storage >

  mirror           0.4.0
```

## Acknowledge

`Acknowledge` on a row opens this form with that alert selected. It lists every active alert that needs an
acknowledgment, so one note can cover several.

```text
  Acknowledge alerts

  [x] hash-mismatch     npm-main  lodash 4.18.1                 2026-12-18 09:14 UTC
  [x] hash-mismatch     npm-main  lodash 4.18.0                 2026-12-18 09:15 UTC
  [ ] break-glass-login                                         2026-12-18 09:20 UTC

  Note  [ compared both hashes with the registry; the 4.18 files were replaced upstream  ]
        required, at most 1,000 bytes

  [ Acknowledge 2 ]  [ Cancel ]
```

Refused, each on its own line above the form; the other selected alerts are acknowledged:

```text
! break-glass-login: you caused this event; another admin or the operator acknowledges it
! failover-address-conflict: another host answered 4 min ago; acknowledge after 10 min without an answer
! disk-low ends when its condition ends and cannot be acknowledged
! Write a note of what you checked, at most 1,000 bytes
```

## From the config file

```text
  Feed             read 11:00 UTC        max age 12 h   mirror.toml

  mirror           0.4.0                 update check off   mirror.toml
```

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Alerts | active alerts, newest first: kind, object, time; `!` and `danger` for a critical alert | the alerts of the status ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md), [alerts and metrics](../concepts/12-alerts-and-metrics.md)) | `Acknowledge`, only on an alert of an event: asks for a note, ends the alert for every admin, and writes the audit log; scope `alerts.write`, held by security admin and admin, never on an alert of the user's own action ([decision 0051](../decisions/0051-alerts-are-acknowledged-by-a-person.md)). An alert of a measured state ends by itself and has no button |
| Acknowledge form | the active alerts that need an acknowledgment, the selected ones checked; the note | the alerts of the status | `Acknowledge <n>` acknowledges the selected alerts with one note and writes one audit log entry `alert.acknowledge` for each ([alerts and metrics](../concepts/12-alerts-and-metrics.md#how-an-alert-ends)). Refused per alert: an alert of an event the user caused, an alert of a measured state, a `failover-address-conflict` before another host was silent for 10 minutes; for all: a missing note or one over 1,000 bytes |
| Requests | open exemption requests | the store | link to `exemptions`, open requests first |
| Blocks, 24 h | count per reason code in the last 24 hours; only codes with a count | the audit log ([reason codes](../concepts/04-policy-model.md#reason-codes)) | a code is a link to `audit-log`, filtered by that code; `Audit log >` without a filter |
| Feed | time of the last feed read, and the maximum age; `!` when the data is missing or older | `feed.max_age`; the feed | none. With old data every version is blocked with `feed-unavailable` |
| Mirrors | count, mirrors whose upstream does not answer, mirrors in dry run | the store, `policy.dry_run` | link to [mirrors-list](mirrors-list.md); `Add mirror` opens [mirror-add](mirror-add.md), admin only |
| Storage | size of the blobs and `cache.max_size`, free disk of the storage volume; `!` below `cache.min_free_disk` | node state; `cache.max_size`, `cache.min_free_disk` ([storage and cache](../concepts/09-storage-and-cache.md#settings)) | link to `storage` |
| mirror | the running version, and a newer one when the daily check found it; `update check off` when it is off | `update.check` ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)) | none; the operator runs `mirror update` on the host |
| `mirror.toml` | a value that the config file sets | [which value wins](../concepts/07-configuration.md#which-value-wins) | none |

| State | What the screen shows |
|---|---|
| Normal | the lines above with their numbers |
| Empty | no mirror, no request, no block; the feed is not read yet, so every version is blocked |
| Error | a `!` line per failed check, and an alert for each |
| From the config file | the file name after a value the file sets |
| Status cannot be read | `! Status unavailable` and nothing else; the error of the core names the reason, as the status endpoint does with `503` |

The page shows numbers of one node. What a cluster adds is in [cluster mode](../concepts/10-cluster-mode.md).

## Text keys

| Key | English |
|---|---|
| `dashboard.alerts` | Alerts <count> |
| `dashboard.acknowledge` | Acknowledge |
| `dashboard.ack.title` | Acknowledge alerts |
| `dashboard.ack.note` | Note |
| `dashboard.ack.note-hint` | required, at most 1,000 bytes |
| `dashboard.ack.refused-own` | <kind>: you caused this event; another admin or the operator acknowledges it |
| `dashboard.ack.refused-measured` | <kind> ends when its condition ends and cannot be acknowledged |
| `dashboard.ack.refused-failover` | failover-address-conflict: another host answered <minutes> min ago; acknowledge after 10 min without an answer |
| `dashboard.ack.refused-ended` | <kind>: the alert ended already |
| `dashboard.ack.refused-not-found` | <kind>: no such alert |
| `dashboard.ack.refused` | <kind>: not acknowledged |
| `dashboard.ack.not-acknowledged` | not acknowledged: <reason> |
| `dashboard.ack.choose` | Choose 1 to 100 alerts |
| `dashboard.ack.nothing` | no alert needs an acknowledgment |
| `dashboard.ack.note-required` | Write a note of what you checked, at most 1,000 bytes |
| `dashboard.alert.update` | <version> available |
| `dashboard.alert.feed-old` | <type>: feed <age> h old, max <max> h |
| `dashboard.alert.storage-full` | free disk <free>, min <min> |
| `dashboard.requests` | Requests |
| `dashboard.requests-open` | <count> open |
| `dashboard.blocks` | Blocks, 24 h |
| `dashboard.feed` | Feed |
| `dashboard.feed-read` | read <time> |
| `dashboard.feed-read-ago` | read <time>, <age> h ago |
| `dashboard.feed-not-read` | not read yet |
| `dashboard.feed-max-age` | max age <age> h |
| `dashboard.feed-blocks-all` | every version blocked: feed-unavailable |
| `dashboard.mirrors` | Mirrors |
| `dashboard.dry-run` | dry run <count> |
| `dashboard.add-mirror` | Add mirror |
| `dashboard.storage` | Storage |
| `dashboard.storage-used` | <used> of <max> |
| `dashboard.free-disk` | free disk <free> |
| `dashboard.free-disk-min` | free disk <free>, min <min> |
| `dashboard.version` | mirror |
| `dashboard.version-available` | <version> available |
| `dashboard.update-check-off` | update check off |
| `dashboard.status-unavailable` | Status unavailable: <reason> |

Reason codes and alert kinds stay as they are; they are not translated.
