# Alerts and metrics

Which conditions raise an alert, where an alert shows, how a monitoring system reads the state of mirror, and which
numbers mirror reports.

Partly built. mirror stores the alerts of the kinds it raises today: `hash-mismatch`, `blob-damaged`,
`publish-time-changed`, `break-glass-login`, `own-approval`, the feed and checksum database kinds,
`local-socket-unavailable`, and `default-opened`. Each one shows in the status endpoint and in `listAlerts` and
`getAlert`. A check without an active alert reports `off`, never `ok`, until every kind of the check is raised. The
operator of the host lists and acknowledges them with `mirror alert list` and `mirror alert ack`; the admin web UI
that acknowledges is not built. A kind
that no code raises yet stays a log line with the attribute `alert`. The metrics port is not built, and
`metrics.enabled = true` stops the start.

mirror offers its alerts and numbers for a monitoring system to read and sends nothing itself
([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md),
[decision 0052](../decisions/0052-mirror-sends-no-alert-itself.md)). The terms are those of
[the overview](01-overview.md).

| Place | Shows | Who reads it |
|---|---|---|
| Admin web UI | the active alerts on the dashboard, with the action to acknowledge an alert that needs it | security admins and admins |
| Terminal UI and commands | the active alerts on the status page; `mirror alert list`, `mirror alert ack <id>... --note <text>` (issue [#111](https://github.com/tobias-nawa/mirror/issues/111)) | the operator of the host |
| Log | one line when an alert is raised, changes its severity, is cleared, or is acknowledged, at the level `error`, `warn`, or `info` by severity, with the attribute `alert` | whoever reads the log of the service |
| Status endpoint | the active alerts and the state of each check, as JSON, on the admin port | a monitoring system with a token with the scope `status.read` |
| Metrics port | the number of active alerts per kind, and the numbers below, in the OpenMetrics text format | a monitoring system with a token with the scope `metrics.read` |

The user web UI shows no alert. The bare `/livez` and `/readyz` carry no alert and no other information
([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)).

## The alert model

An alert is a record of a condition that needs a person. Each one has these fields:

| Field | Content |
|---|---|
| id | random, unique in the cluster |
| kind | stable, kebab-case. Where a reason code of [the policy model](04-policy-model.md) names the same condition, the kind is that code: `hash-mismatch`, `download-mismatch`, `download-invalid`, `blob-damaged`, `feed-unavailable`, `upstream-unavailable`, `storage-full`, `audit-unavailable`, `auth-unavailable`, `policy-unavailable`, `no-quorum`. |
| severity | `critical`, `warning`, or `info` |
| scope | `node`: the condition is on one node. `cluster`: the condition is in the agreed state, and every node shows the alert. |
| node | the name of the node that raised it |
| subject | what the alert is about, from a fixed list of fields per kind: mirror, package type, package, version, file, port, certificate, setting, token id, node, value, limit. `value` and `limit` are numbers that mirror measured or set, never a value from an upstream. |
| raised | the time it was raised |
| last seen | the time the condition was last seen, and the count of events that were folded into the alert |
| state | `active`; `acknowledged` by a person; or `cleared` when its condition ended, with the time of the end. Who acknowledged and the note are shown only to a security admin or admin in the admin web UI and through the local socket, see [who sees an acknowledgment](#who-sees-an-acknowledgment). |
| audit entry | the node and the sequence number of the audit log entry of the event that raised it, where there is one; they name the entry on every node (`getAuditEntry`, `docs/concepts/08-api.md`) |
| message | one line in English: what happened, why, and what to do ([style](../contribute/style.md#error-messages-and-screen-text)). The web UIs build their own text from the kind and the subject, in the language of the user ([decision 0028](../decisions/0028-web-ui-languages.md)). |

- Each raise and each change of severity writes the audit log entry `alert.raise`, each clear `alert.clear`, and each
  acknowledgment `alert.acknowledge` ([decision 0027](../decisions/0027-audit-log-in-the-database.md)). The kinds
  `alert.raise` and `alert.clear` come with the migration of the alert state. The entry of the event that raised the
  alert names the user, the token, or the client address where there is one.
- An alert that changes its severity keeps its id. It never goes down a level: it stays at the higher level until it
  ends.

### Folding and limits

An attacker who controls an upstream or the feed can cause many events. These rules bound what they cause.

- The key of an active alert is its kind and the key fields of its subject: mirror, package type, package, version,
  file, port, certificate, setting, token id, and node, as far as the kind has them. A value from an upstream, such
  as the hash found, a recorded hash, or a publish time, is never part of the key or the subject. It goes into the
  audit log entry of the event, which the alert points to.
- The stored `subject_key` is the SHA-256 of the kind and the full key field values, before any field is cut for
  display. Two names that differ only after byte 200 are two alerts.
- One alert is active per key. A new event with the same key while it is active raises the count and the last-seen
  time. After the alert ended, the next event raises a new alert.
- An alert links the audit log entries of its first 100 events. After that only the count and the last-seen time
  change; the audit log still holds every event. A summary alert follows the same bound, so one alert never holds
  more than 100 links.
- At most 100 alerts of one kind are active per mirror, or per kind for a kind without a mirror. Past that, one
  summary alert of that kind and mirror counts the further events; its subject names the kind and the mirror only.
  It ends like the alerts it counts.
- `break-glass-login` on the admin port folds nothing and has no cap: each attempt is an alert of its own and never
  goes into a summary. On another port, where the break-glass admin does not exist, the attempts fold into one alert
  per port, because callers without a session from many addresses must not raise critical alerts without a bound.
  Its number on the admin port is bounded by the waits after failed logins, which double from 30 seconds up to 1 hour, and by
  the 100th failure in a row, which disables the secret ([roles](05-roles-and-auth.md#break-glass-admin); in a
  cluster the leader counts the failures for every node, [decision 0061](../decisions/0061-logins-and-sessions-in-a-cluster.md)). The API concept limits
  requests that fail with `401` to 10 per minute per client address (issue
  [#17](https://github.com/tobias-nawa/mirror/issues/17)).
- Every field of a subject is at most 200 bytes and passes the checks that the audit log applies to text (valid
  UTF-8, no control character, no text in the form of a token). A longer field is cut at a character boundary and
  ends in `...`; a field that fails a check is left out, and the subject marks it as `refused`. Every output escapes
  the fields: HTML templates in the web UIs, JSON on the status endpoint, the terminal UI removes control sequences,
  and the log quotes them.

### Severities

| Severity | Meaning | Who reacts |
|---|---|---|
| `critical` | mirror blocks or refuses requests now, or a security control fired | a person now, also at night |
| `warning` | something fails within days unless a person acts, or a safety margin is gone | a person on the next working day |
| `info` | a setting that opens a strict default is in force, or a fact a person should see once | nobody is called; the screens and the metrics show it |

The three levels are the three ways a team routes an alert: call someone, open a ticket, show it. The log line of an
alert has the level `error` for `critical`, `warn` for `warning`, and `info` for `info`.

### How an alert ends

| Way | Applies to | Rule |
|---|---|---|
| Cleared | conditions with a state that mirror can measure again: a full disk, an old feed, an unreachable node | The alert ends when the clear condition of its row holds. It cannot be acknowledged; a team silences it in its monitoring system. |
| Acknowledged | events that happened at one moment and may be an attack: a changed hash, a login as the break-glass admin, an opened cluster port | The alert stays active until a person acknowledges it, also when nothing happens after the event and across every restart. |

Who may acknowledge ([decision 0051](../decisions/0051-alerts-are-acknowledged-by-a-person.md)):

- A security admin or an admin, logged in to the admin web UI, or the operator of the host with
  `mirror alert ack <id>... --note <text>` on the local socket. No token holds `alerts.write`, and the admin API has
  no route that acknowledges.
- Never the principal who caused one of the events folded into the alert: a user of mirror, or the operating system
  user that the audit log entry of a command names. The check looks at every folded event. Only an action that
  changes something makes its principal the cause: a login, a break-glass login, a release, an approval, an
  exemption, a change of a setting or the policy, or a command. A pull, a download, and a scheduled job never do, so
  an admin whose CI token pulled a file with a changed hash can acknowledge its `hash-mismatch`. The
  break-glass admin cannot acknowledge a `break-glass-login`, an admin cannot acknowledge their own release or own
  approval, and an operator cannot acknowledge the `cluster-port-open` of their own command. Another security admin,
  admin, or operator can.
- These rules hold for every kind, `recovered` included.
- Every acknowledgment needs a note of what the person checked, at most 1,000 bytes, with the checks of a reason in
  the audit log. One acknowledgment can cover several alerts with one note, in the web UI and with several ids on
  the command line; each alert gets its own `alert.acknowledge` entry, and an alert that a rule refuses is named with
  its reason while the others are acknowledged.
- An acknowledgment is a change of the agreed state, as a command with the person as the actor
  ([architecture](06-architecture.md)). It reaches every node.
- An acknowledgment lifts nothing. A version with `hash-mismatch` stays blocked, and a release stays in force.

### Where the state is kept

| Rule | Value |
|---|---|
| Tables | `alerts`: `id`, `kind`, `severity`, `scope`, `node`, `subject_key`, `subject`, `count`, `raised_at`, `last_seen_at`, `state`, `ended_at`, `acknowledged_by`, `note`, `raise_entry_node`, `raise_entry_seq`. `alert_events`: `alert_id`, `audit_entry_node`, `audit_entry_seq`, at most 100 rows per alert. `alert_causes`: `alert_id`, `actor`, the principal of each own action that an event of the alert came from, so the rule of the own action holds past the 100 links. Node and sequence number name an audit log entry on every node. Created by a migration of the database ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)). |
| Which state | a cluster alert and every acknowledgment are agreed state, written by the apply function; a node alert is state of its node ([architecture](06-architecture.md)) |
| Restart | the alerts survive it. A measured alert is checked again after the start; an alert that needs an acknowledgment ends only with one. |
| Database unavailable | an alert that mirror cannot write, such as `audit-unavailable` or `auth-unavailable`, is held in memory, logged, shown in the terminal UI, and written with its `alert.raise` entry when the database answers again. It keeps the time of its event, and later raises and clears wait behind it in their order; one that the rules of the tables refuse is logged and dropped. Identical raises held in memory, of the same kind, subject, severity, and cause and without an entry of their own, merge into one with their count and the times of the first and the last event, so a flood of failed logins takes one place. The status endpoint and the metrics port show it as long as they can check a token. When the database cannot be read at all, both answer `503` with the code `unavailable`. The failed scrape is then the alert: the rule `MirrorDown` of [the metrics port](#the-metrics-port). |
| Ended alerts | kept for 90 days, then deleted; their audit log entries stay. The global setting `alerts.keep_ended` (duration, `"30d"` or longer) changes the time ([config reference](../use/config-reference.md#alerts)). |

### Who sees an acknowledgment

| Reader | Sees |
|---|---|
| Security admin or admin in the admin web UI, the operator through the local socket | the state, the time, who acknowledged, and the note |
| A token with `status.read` on the status endpoint and the alert list of the admin API | the state `acknowledged` and the time of the end; never the name or the note |
| A token with `audit.read` | the audit log entry `alert.acknowledge`, which holds the name and the note |

### Windows and hysteresis

A load or a capacity is never judged from the value of one moment. mirror samples each measured value once a minute.
The windows and margins below are starting values, and a test moves each value across its threshold.

- A measured alert is raised when its raise condition held in every sample of its raise window.
- It is cleared when its clear condition held in every sample of its clear window. The clear condition has a margin
  against the raise condition, so a value near the threshold does not raise and clear in turns.
- An event raises at once. A state that mirror sets itself, such as a setting or a block, raises and clears at once.

### What an alert never contains

What a token reads of an alert, on the status endpoint, the admin API, or the metrics port, never contains a secret,
the secret or hash of a token, a password, the content of a key file, a file path, a user name, a client address, or
a value or text from an upstream response or the malware feed, such as a hash, a publish time, an error text, or a
record id. A file is named by its name in the package, never by its place on disk. Only a security admin or admin in
the admin web UI and the operator see who acknowledged. The audit log entry that the alert points to holds the
hashes, the times, the user, the token id, the client address, and the record ids, for a reader with `audit.read`
([roles](05-roles-and-auth.md)).

## Alerts

Every alert of the concept documents, the decision records, and the code. The column "Ack" says whether the alert
ends with an acknowledgment.

### Security events

| Kind | Severity | Scope | Raised when | Cleared when | Ack |
|---|---|---|---|---|---|
| `hash-mismatch` | critical | cluster | a file arrives with another hash than the hash record of its name and version (check 4 of the [policy model](04-policy-model.md), the [write path](09-storage-and-cache.md#write-path)) | acknowledged; the version stays blocked | yes |
| `checksum-database-misbehavior` | critical | node | the Go checksum database signed a tree head that conflicts with the one this node stored, or a record for another module version ([decision 0042](../decisions/0042-go-checksum-database.md)). The node uses no record of it until it restarts, so a Go module version without a record is blocked with `hash-missing`. | acknowledged | yes |
| `break-glass-login` | critical | cluster | any login attempt as the break-glass admin, failed or not ([roles](05-roles-and-auth.md#break-glass-admin)) | acknowledged | yes |
| `failover-address-conflict` | critical | node | another host answers for the failover address, or the holder does not answer ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)) | acknowledged, after no other host answered for 10 minutes; never by itself | yes |
| `audit-copy-broken` | critical | node | this voting node received an audit log entry that does not fit the chain of the node that sent it, and stopped the copy of that node ([decision 0057](../decisions/0057-audit-log-copied-to-the-voting-nodes.md)) | acknowledged | yes |
| `first-sight-mismatch` | critical | cluster | the leader fetched the upstream metadata of a version that another node saw first, and it states another hash, or a publish time more than 1 hour from the proposed one ([decision 0055](../decisions/0055-node-keys-joins-and-the-ca-key.md)). The file is not served. | acknowledged | yes |
| `download-mismatch` | warning | node | the downloaded bytes differ from the hash in the upstream metadata, and mirror discarded them ([errors](04-policy-model.md#errors-that-are-not-decisions)). A file that is not a valid archive is `download-invalid`. | acknowledged | yes |
| `blob-damaged` | warning | node | the scrub or a serve finds a blob whose bytes do not match its name ([on a mismatch](09-storage-and-cache.md#on-a-mismatch)); the subject says whether the fetch again repaired it | acknowledged | yes |
| `blob-missing` | warning | node | a database entry has no file ([scrub](09-storage-and-cache.md#scrub)) | acknowledged | yes |
| `publish-time-changed` | warning | cluster | the upstream states another publish time than the one stored ([decision 0043](../decisions/0043-publish-time-pinned-at-first-sight.md)); the audit log entry `publish-time.change` holds both times | acknowledged; the stored time stays | yes |
| `tag-moved` | warning | cluster | an OCI tag points to another digest than the one recorded ([security defaults](03-security-defaults.md)) | acknowledged; what a client gets is decided with issue [#36](https://github.com/tobias-nawa/mirror/issues/36) | yes |
| `feed-record-skipped` | warning | node | the malware feed names a record id in the form of a token of mirror, and the record is left out | acknowledged | yes |
| `malware-release` | warning | cluster | a release of a version that the feed reports comes into force ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) | acknowledged | yes |
| `own-approval` | warning | cluster | a security admin or an admin approved an own request with `policy.approve_own_request` ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) | acknowledged | yes |
| `cluster-port-open` | warning | node | an operator opened the cluster port ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)); the audit log entry is `cluster.port-open` | acknowledged | yes |

### Serving stops

| Kind | Severity | Scope | Raised when | Cleared when | Ack |
|---|---|---|---|---|---|
| `no-quorum` | critical | node | this node held no fresh confirmation for 1 minute and answers no package request ([decision 0037](../decisions/0037-a-node-serves-only-with-a-fresh-confirmation.md)); never on a single node. A write refused with `no-quorum` during an election raises no alert of its own. | it held a confirmation for 1 minute | no |
| `feed-unavailable` | critical | node | the feed data of a package type is older than `feed.max_age`, or was never read: every version of that type that the feed does not list is blocked, and `/readyz` answers that the node may not serve ([security defaults](03-security-defaults.md)) | an update of that type succeeded | no |
| `policy-unavailable` | critical | node | the policy could not be read, so a version was blocked | the policy was read for 5 minutes without a failure | no |
| `auth-unavailable` | critical | node | the database could not be read to check a credential, so a request was refused ([fail closed](05-roles-and-auth.md#fail-closed)) | credentials were checked for 5 minutes without a failure | no |
| `audit-unavailable` | critical | node | an audit log entry could not be written, so the request failed | entries were written for 5 minutes without a failure | no |
| `storage-full` | critical | node | the cache limits cannot be met and a file could not be stored ([when the limits cannot be met](09-storage-and-cache.md#when-the-limits-cannot-be-met)) | a file can be stored again; a failed store within 10 minutes after that reopens the same alert | no |

### Upkeep and capacity

| Kind | Severity | Scope | Raised when | Cleared when | Ack |
|---|---|---|---|---|---|
| `feed-update-failed` | warning | node | the last update of the feed data of a package type failed; the data stays as it was, and the `feed.update` entry of the audit log has the reason | an update of that type succeeded | no |
| `feed-record-unreadable` | warning | node | a record of the malware feed does not parse, and mirror blocks every version of the packages it names | the record parses, or the feed no longer lists it | no |
| `download-invalid` | warning | node | a downloaded file is not a valid archive of its package type, and mirror discarded it. The download is refused with `download-invalid` ([errors](04-policy-model.md#errors-that-are-not-decisions)). | a download of the same file was valid, or 24 hours passed without another invalid one | no |
| `checksum-database-unavailable` | warning | node | for 5 minutes every lookup in the Go checksum database failed because it could not be reached, with at least 3 lookups; a Go module version without a stored record is blocked with `hash-missing` ([decision 0042](../decisions/0042-go-checksum-database.md)) | lookups reached it for 5 minutes, none failed | no |
| `upstream-unavailable` | warning | node | for 5 minutes every request of a mirror to its upstream failed as "down" ([stale metadata](09-storage-and-cache.md#stale-metadata-when-an-upstream-is-down)), with at least 3 requests | requests succeeded for 5 minutes, none failed | no |
| `stale-metadata` | warning | node | a mirror serves metadata past its lifetime under `cache.stale_if_down` | the metadata was fetched again | no |
| `disk-low` | warning | node | for 15 minutes the volume of the database had less free space than twice the size of the database, or 1 GiB if that is more. A migration writes one copy of the database first ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)). | free space above 1.25 times that limit for 15 minutes | no |
| `scrub-slow` | warning | node | a pass of the scrub did not finish within `cache.scrub_interval` | a pass finished within the interval | no |
| `certificate-expiring` | warning; critical 7 days before | node | a server certificate of a port expires within 30 days: a certificate of the operator, or one of the CA of mirror that was not renewed | a certificate valid for more than 30 days is in use | no |
| `ca-expiring` | warning; critical 30 days before | node | the CA certificate of mirror expires within 180 days. Every client needs the new CA certificate, so the warning comes early. | a CA certificate valid for more than 180 days is in use | no |
| `token-expiring` | warning | cluster | a machine token expires within 14 days ([roles](05-roles-and-auth.md#tokens)) | the token was rotated or revoked, or 7 days after it expired | no |
| `backup-failed` | warning | node | planned: a scheduled or command backup failed, ran longer than 1 hour, or was refused because the volume had less free space than twice the size of the database ([backups](11-host-operation.md#backups)) | the next backup succeeded | no |
| `backup-old` | warning | node | planned: the newest scheduled or command backup is older than twice `database.backup_interval`; never with the interval `"0"` ([backups](11-host-operation.md#backups)) | a backup was written | no |
| `local-socket-unavailable` | warning | node | planned: on Windows the listener of the local socket could not create a pipe instance, or a new instance failed its owner and access list check, and stopped the local socket; the ports keep serving ([Windows](11-host-operation.md#windows)) | the next start | no |
| `capacity-short` | warning | cluster | the other nodes could not carry the peak load after the loss of one node, see [capacity](#capacity-after-the-loss-of-a-node) | see there | no |
| `update-check-failed` | warning | node | planned: the daily check could not fetch the release manifest or its signature ([updates](15-updates.md#the-daily-check)) | the next check fetched both | no |
| `release-refused` | warning | node | planned: the release manifest failed a check: size, signature, format, or sequence number ([updates](15-updates.md#verification)); the subject names the check | the next check accepted a manifest | no |
| `release-freshness-unknown` | warning | node | planned: the release timestamp is missing, expired, or names another manifest, so the newest release is unknown ([updates](15-updates.md#verification)) | the next check found a valid timestamp | no |
| `update-available` | info | node | the daily check finds a newer signed release whose cooldown passed ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)) | the node runs that version or a newer one | no |
| `default-opened` | info | cluster; node for a port | a setting of [settings that open a strict default](../use/config-reference.md#settings-that-open-a-strict-default) is in force, or a port has `tls = "off"` or `tls = "proxy"` ([decision 0019](../decisions/0019-tls-on-by-default.md)). One alert per setting and place; the subject names the setting, and the mirror or the port. | the setting is off | no |

A cache at `cache.max_size` is no alert: it evicts, which is its job. The alerts are the full disk (`storage-full`)
and too little room for the database (`disk-low`).

Each node reads the feed itself, so the feed alerts have the scope `node` until the feed state is part of the agreed
state (issue [#110](https://github.com/tobias-nawa/mirror/issues/110)).

### Cluster

[Cluster mode](10-cluster-mode.md#alerts) owns these conditions; the values here are starting values. None of them is raised on a single node, except `recovered`.

| Kind | Severity | Scope | Raised when | Cleared when | Ack |
|---|---|---|---|---|---|
| `recovered` | critical | cluster | an operator forced a recovery after the majority was lost for good | acknowledged after a review of the changes the recovery lists, by the rules of [who may acknowledge](#how-an-alert-ends) | yes |
| `ca-rotation-needed` | critical | cluster | a node that held the CA key was removed, or a recovery ran ([decision 0055](../decisions/0055-node-keys-joins-and-the-ca-key.md)). The alert says that clients trust the old CA certificate until their operators remove it. | `mirror cluster rotate-ca --finish` ran | no |
| `cluster-no-spare` | warning; info with two full nodes | cluster | the cluster can lose no node: a voting node is down, or there are two full nodes ([decision 0036](../decisions/0036-mirror-assigns-the-kinds-of-nodes.md)) | the cluster can lose a node | no |
| `cluster-even` | warning | cluster | the number of voting nodes was even for 10 minutes: a change is stuck halfway | the number is odd | no |
| `node-unreachable` | warning after 5 minutes; critical after 24 hours | cluster | a member had no contact with the leader | contact for 5 minutes, or the member was removed | no |
| `version-skew` | warning | cluster | nodes ran different releases for 24 hours, the cluster version was not raised 24 hours after every node could run it, or a node is too old or too new to join ([decision 0059](../decisions/0059-cluster-version-raised-by-a-person.md)). This is also the alert of an upgrade that waits for `mirror cluster finish-upgrade`; a migration of the database runs on each node at its start and raises none. | one release on every node, and the cluster version raised | no |
| `audit-copy-behind` | warning | cluster | audit log entries of a node are not on a majority of the voting nodes after 10 minutes ([decision 0057](../decisions/0057-audit-log-copied-to-the-voting-nodes.md)) | they are | no |
| `leader-unstable` | warning | cluster | the leader changed more than 3 times within one hour | one hour without a change | no |
| `link-slow` | warning | cluster | the median of the round trip and the disk sync of the log between the leader and a voting node over 5 minutes was above 50 ms | below 40 ms for 10 minutes | no |
| `clock-skew` | warning; critical above 10 seconds | node | the wall clock of this node differs from the reference by more than 1 second: the median of the voting nodes' clocks, or the leader's clock with fewer than 3 voting nodes, which the alert then says no majority can check. Above 10 seconds the node serves nothing ([decision 0058](../decisions/0058-bounds-of-the-serving-rule.md)). | below 1 second for 10 minutes | no |
| `config-differs` | warning | cluster | the agreed settings in the config file of a node differ from the agreed state | the file and the state agree | no |
| `node-behind` | info | cluster | a node joined or returned and has not caught up for 10 minutes | it caught up | no |

## Capacity after the loss of a node

`capacity-short` says that the cluster could not carry its peak load if one node failed. It uses bytes sent on the
repository port: every serve hashes the whole blob before it sends it
([fixed rule 4](09-storage-and-cache.md#fixed-rules)), so CPU time and disk reads grow with bytes, not with requests.

| Value | Measured as |
|---|---|
| Load | bytes sent on the repository port per second, summed over the serving nodes, as an average over 5 minutes |
| Peak | the highest load of the last 7 days |
| Capacity of a node | the node setting `capacity.send_rate`, a size per second from a load test, when it is set. Otherwise an estimate: the bytes per second the node sent in its busiest 5 minutes of the last 7 days, divided by its CPU share in those 5 minutes but by at least 10%, times 0.8. The CPU share is the CPU time of the process over the CPU time the Go runtime may use (`GOMAXPROCS`). |
| Condition | the peak is larger than the sum of the capacities of all serving nodes, minus the largest one |

- mirror evaluates the condition once an hour. The alert is raised when it held at 3 evaluations in a row, and
  cleared when the peak was below 90% of that sum at 3 evaluations in a row.
- It is not evaluated with fewer than 2 serving nodes, or with less than 24 hours of measurements.
- Each node writes its 5-minute averages of bytes sent and CPU time to its node state in the database and keeps
  7 days of them, so a restart loses no measurement.
- The estimate assumes that CPU is the first limit, since every served byte is hashed. A node whose network or disk
  is the limit needs `capacity.send_rate`. The status shows for each node whether its capacity is set or estimated.
- `capacity.send_rate` is not set by default and goes into the config reference with cluster mode (issue
  [#110](https://github.com/tobias-nawa/mirror/issues/110)).

## The status endpoint

`GET /api/v1/status` on the admin port.

| Rule | Value |
|---|---|
| Credential | a token with the scope `status.read` ([roles](05-roles-and-auth.md)). A logged-in security admin or admin sees the same content on the dashboard of the admin web UI. |
| Answer | `200` with `application/json` whenever the node can answer, also when it reports a critical alert. A monitoring system then tells "mirror is down" (no answer) from "mirror reports a problem" (the body). |
| Errors | `401` without a valid token, `403` without the scope, `429` over the rate limit, `503` when the credential cannot be checked, as problem details ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)) like every admin API error |
| Rate limit | per token: 2 requests at the same time and 12 per minute, then `429` with `Retry-After`; per client address: 10 refused credentials per minute, then `429` for 5 minutes. Starting values, the same as on the metrics port. |
| Caching | `Cache-Control: no-store` |
| Size | at most 500 alerts, the most severe first, then the oldest; `truncated` says that more exist. The metrics count all of them. |
| Content | the cluster alerts, and the node alerts of this node. A monitoring system asks every node. |

The admin API also lists the alerts that ended, newest first, page by page with a cursor and a page size of at most
100, with a token with `status.read`. No route of the admin API acknowledges an alert ([decision 0051](../decisions/0051-alerts-are-acknowledged-by-a-person.md)).

```json
{
  "node": "mirror-1",
  "mirror_version": "1.0.0",
  "time": "2026-12-18T14:05:00Z",
  "ready": true,
  "checks": [
    {"name": "integrity", "state": "critical", "since": "2026-12-18T13:58:40Z", "message": "1 alert: hash-mismatch"},
    {"name": "feed", "state": "ok", "since": "2026-12-17T02:00:11Z"}
  ],
  "alerts": [
    {"id": "a8c41f0e2b77", "kind": "hash-mismatch", "severity": "critical", "scope": "cluster", "state": "active",
     "node": "mirror-1", "needs_ack": true, "count": 2,
     "raised_at": "2026-12-18T13:58:40Z", "last_seen_at": "2026-12-18T14:01:02Z", "audit_entry": {"node": "mirror-1", "seq": 48213},
     "subject": {"mirror": "npm-main", "type": "npm", "package": "lodash", "version": "4.18.1",
                 "file": "lodash-4.18.1.tgz"},
     "message": "lodash 4.18.1 on npm-main has another hash than its record and stays blocked. Compare the hashes in the audit entry, then ack."}
  ],
  "truncated": false
}
```

| Field | Content |
|---|---|
| `node`, `mirror_version`, `time` | the name of the node that answers, its version of mirror, and the time of the answer |
| `ready` | the answer of `/readyz`: whether this node may answer package requests now |
| `checks` | every check, always in the list, with its state (`ok`, `info`, `warning`, `critical`, or `off`), the time of its last change, and a message when it is not `ok` |
| `alerts` | the active alerts, with the fields of [the alert model](#the-alert-model); time values in RFC 3339, UTC. Never what [an alert never contains](#what-an-alert-never-contains), a setting value, or a secret reference. |
| `truncated` | `true` when more than 500 alerts are active |

A check takes the most severe state of its active alerts, since the newest raise among the alerts of that state. It
counts every active alert, also past the 500 of the list. `off` means the check does not run, such as `update` with
`update.check = false`. A check that goes back to `off` when its last alert ends shows that end as its time.

| Check | Alert kinds |
|---|---|
| `serving` | `no-quorum` |
| `integrity` | `hash-mismatch`, `download-mismatch`, `download-invalid`, `blob-damaged`, `blob-missing`, `tag-moved`, `publish-time-changed`, `checksum-database-misbehavior`, `checksum-database-unavailable`, `first-sight-mismatch` |
| `access` | `break-glass-login`, `own-approval`, `malware-release`, `token-expiring`, `default-opened`, `local-socket-unavailable` |
| `feed` | `feed-unavailable`, `feed-update-failed`, `feed-record-unreadable`, `feed-record-skipped` |
| `upstreams` | `upstream-unavailable`, `stale-metadata` |
| `storage` | `storage-full`, `disk-low`, `scrub-slow` |
| `database` | `audit-unavailable`, `auth-unavailable`, `policy-unavailable`, `backup-failed`, `backup-old` |
| `certificates` | `certificate-expiring`, `ca-expiring` |
| `update` | `update-available`, `update-check-failed`, `release-refused`, `release-freshness-unknown` |
| `cluster` | the kinds of [Cluster](#cluster), `cluster-port-open`, `failover-address-conflict`, `audit-copy-broken`, `capacity-short` |

## Metrics

The metrics port serves one document in the
[OpenMetrics text format](https://prometheus.io/docs/specs/om/open_metrics_spec/), version 1.0.0, written by code of
mirror ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)).

- Content type `application/openmetrics-text; version=1.0.0; charset=utf-8`, and the last line is `# EOF`, as the
  specification requires.
- Every name starts with `mirror_`, is in snake case, uses base units (seconds, bytes) and ends with the unit, and a
  counter sample ends with `_total`
  ([OpenMetrics](https://prometheus.io/docs/specs/om/open_metrics_spec/),
  [metric naming](https://prometheus.io/docs/practices/naming/)). A family with a unit has a `# UNIT` line.
- No sample has a timestamp: the specification says metric points should not have one, and the monitoring system
  sets its own ([writing exporters](https://prometheus.io/docs/instrumenting/writing_exporters/)).
- A scrape reads counters and state that mirror keeps anyway, including the samples of the alert windows and the
  capacity measurements; it starts no work of its own.
- Every label value comes from a set that the code fixes. No metric names a package, a user, a token, a client
  address, or a name that a person chose, such as a mirror or a node
  ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md),
  [decision 0053](../decisions/0053-metric-labels-from-fixed-sets.md)).

```text
# TYPE mirror_build info
mirror_build_info{version="1.0.0",go_version="go1.27.5"} 1
# TYPE mirror_http_requests counter
mirror_http_requests_total{port="repository",class="2xx"} 18241
# TYPE mirror_cache_size_bytes gauge
# UNIT mirror_cache_size_bytes bytes
mirror_cache_size_bytes 41231564800
# TYPE mirror_check stateset
mirror_check{check="feed",mirror_check="ok"} 1
mirror_check{check="feed",mirror_check="info"} 0
mirror_check{check="feed",mirror_check="warning"} 0
mirror_check{check="feed",mirror_check="critical"} 0
mirror_check{check="feed",mirror_check="off"} 0
# TYPE mirror_alerts gauge
mirror_alerts{kind="hash-mismatch",severity="critical",scope="cluster"} 1
# EOF
```

### Metric families

The name is the family name; a counter adds `_total` to each sample, a histogram adds `_bucket`, `_count`, and
`_sum`, and an info family adds `_info`.

Requests and decisions:

| Name | Type | Unit | Labels | Counts |
|---|---|---|---|---|
| `mirror_http_requests` | counter | | `port`, `class` | requests answered, by port and status class `2xx` to `5xx` |
| `mirror_http_request_duration_seconds` | histogram | seconds | `port` | time from the request to the last byte of the answer |
| `mirror_http_sent_bytes` | counter | bytes | `port` | bytes of response bodies |
| `mirror_http_refused` | counter | | `port`, `reason` | requests refused before a route: `rate-limit`, `credential`, `scope`, `size` |
| `mirror_package_requests` | counter | | `type`, `kind`, `code` | package requests by the kind (`metadata`, `file`) and the answer: `ok`, or the reason or error code of the [policy model](04-policy-model.md) |
| `mirror_decisions` | counter | | `type`, `code` | decisions for one version; a metadata request makes one per listed version |
| `mirror_logins` | counter | | `port`, `method`, `result` | login attempts; `method` is `local`, `oidc`, or `break-glass`; `result` is `ok`, `failed`, or `locked` |

Cache, storage, and database:

| Name | Type | Unit | Labels | Counts |
|---|---|---|---|---|
| `mirror_cache_size_bytes` | gauge | bytes | | bytes of all blobs, each blob once |
| `mirror_cache_limit_bytes` | gauge | bytes | | the global `cache.max_size` in force |
| `mirror_cache_blobs` | gauge | | | number of blobs |
| `mirror_cache_lookups` | counter | | `type`, `result` | file requests: `hit`, `miss`, `pass-through` |
| `mirror_cache_evicted_bytes` | counter | bytes | `reason` | `unused`, `free-disk`, `max-size`, `mirror-max-size` ([eviction](09-storage-and-cache.md#eviction)) |
| `mirror_quarantine_size_bytes` | gauge | bytes | | bytes of quarantined files |
| `mirror_scrub_read_bytes` | counter | bytes | | bytes the scrub read |
| `mirror_scrub_findings` | counter | | `finding` | `damaged`, `missing` |
| `mirror_scrub_pass_duration_seconds` | gauge | seconds | | length of the last finished pass |
| `mirror_volume_free_bytes` | gauge | bytes | `volume` | free space; `volume` is `storage` or `database` |
| `mirror_volume_size_bytes` | gauge | bytes | `volume` | size of the volume |
| `mirror_database_size_bytes` | gauge | bytes | | size of the database file |
| `mirror_database_commit_duration_seconds` | histogram | seconds | | one commit, which carries the writes of many requests |
| `mirror_audit_entries` | counter | | | audit log entries this node wrote |
| `mirror_audit_failures` | counter | | | entries that could not be written; each one failed a request |

Upstreams, feed, certificates, and tokens:

| Name | Type | Unit | Labels | Counts |
|---|---|---|---|---|
| `mirror_upstream_requests` | counter | | `type`, `result` | `ok`, `not-found`, `status-5xx`, `timeout`, `connect`, `tls`, `address-refused`, `size-limit` |
| `mirror_upstream_request_duration_seconds` | histogram | seconds | `type` | time to the last byte of an upstream response |
| `mirror_upstream_received_bytes` | counter | bytes | `type` | bytes received from upstreams |
| `mirror_feed_read_timestamp_seconds` | gauge | seconds | `type` | start of the last complete update of the feed data of the package type; the feed age is the scrape time minus this |
| `mirror_feed_max_age_seconds` | gauge | seconds | | `feed.max_age` |
| `mirror_feed_updates` | counter | | `type`, `result` | `ok`, `failed` |
| `mirror_certificate_expiry_timestamp_seconds` | gauge | seconds | `certificate` | end of validity: `ca`, `repository`, `user`, `admin`, `metrics` |
| `mirror_tokens_expiring` | gauge | | | machine tokens that expire within 14 days |

Node, cluster, and alerts:

| Name | Type | Unit | Labels | Counts |
|---|---|---|---|---|
| `mirror_build` | info | | `version`, `go_version` | the version of this node |
| `mirror_start_timestamp_seconds` | gauge | seconds | | start of the process |
| `mirror_cpu_seconds` | counter | seconds | | CPU time of the process; the capacity estimate uses it |
| `mirror_runtime_memory_bytes` | gauge | bytes | | memory the Go runtime holds from the system |
| `mirror_ready` | gauge | | | 1 while `/readyz` says this node may answer package requests, else 0 |
| `mirror_cluster_confirmation_age_seconds` | gauge | seconds | | age of the freshest confirmation this node holds ([decision 0037](../decisions/0037-a-node-serves-only-with-a-fresh-confirmation.md)) |
| `mirror_cluster_nodes` | gauge | | `kind`, `state` | members; `kind` is `voting`, `standby`, or `serve-only`; `state` is `reachable`, `unreachable`, or `behind` |
| `mirror_cluster_can_lose_nodes` | gauge | | | how many nodes the cluster can lose ([decision 0036](../decisions/0036-mirror-assigns-the-kinds-of-nodes.md)) |
| `mirror_cluster_leader` | gauge | | | 1 on the leader, else 0 |
| `mirror_cluster_leader_changes` | counter | | | changes of the leader that this node saw |
| `mirror_cluster_round_trip_max_seconds` | gauge | seconds | | the highest median over 5 minutes of the round trip and the disk sync of the log to any other voting node; `link-slow` names the node |
| `mirror_alerts` | gauge | | `kind`, `severity`, `scope` | active alerts per kind and severity |
| `mirror_alerts_raised` | counter | | `kind`, `severity` | alerts raised since the start |
| `mirror_check` | stateset | | `check` | the state of each check of the status endpoint |

- The histograms share one set of buckets, in seconds: 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1,
  2.5, 5, 10, 30, 60, 300, and `+Inf`. One set lets families be compared; a file of several GB takes minutes, so the
  set ends at 5 minutes. Buckets are cumulative and need a `+Inf` bucket
  ([OpenMetrics](https://prometheus.io/docs/specs/om/open_metrics_spec/)). A changed set breaks stored queries, so it
  changes only with a new metric name.
- The cluster families are planned with [cluster mode](10-cluster-mode.md). A single node
  exposes them too: one reachable voting node, which is the leader and can lose no node.
- `mirror_alerts` has one series for each kind and each severity that kind can have, always, with 0 when no alert is
  active. A missing series then means a missing scrape, not a quiet node. A gauge carries the count and the severity;
  a stateset has one label for all its states, so it could not carry a severity per kind. The checks have a fixed set
  of states, which is what a stateset is for.
- A cluster alert shows on every node. A monitoring system takes the maximum over the nodes, as in the rule below.

### Cardinality

| Label | Values | Count |
|---|---|---|
| `port` | `repository`, `user`, `admin`, `metrics` | 4 |
| `type` | `go`, `pypi`, `npm`, `oci`, `cargo`, `maven`, `nuget`, `rpm`, `apt`, `apk`, `pacman` ([config reference](../use/config-reference.md#levels)) | 11 |
| `code` | the reason codes and error codes of the [policy model](04-policy-model.md) | about 25 |
| `kind` | the alert kinds on alert families; `metadata` or `file` on package requests; the kinds of nodes on cluster families | about 50; 2; 3 |
| `class`, `reason`, `result`, `method`, `finding`, `volume`, `certificate`, `check`, `severity`, `scope`, `state` | fixed on this page | 11 or fewer each |

- A series of a counter appears after its first increment. The alert gauges and the stateset are always present.
- A test builds every series a node with all package types can expose and fails above 2,000 series. The OpenMetrics
  specification asks for care above 10,000 series in one exposition.

## The metrics port

| Rule | Value |
|---|---|
| Listener | off by default (`metrics.enabled`); port 20477 (`metrics.port`), on loopback (`metrics.addresses`) ([config reference](../use/config-reference.md#metrics), [decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Route | `GET /metrics`, the one route. Any other path answers `404`, another method `405`. |
| TLS | always, with the server certificate from the CA of mirror, for the names in `tls.names`. No setting turns it off. |
| Credential | a token with the scope `metrics.read`, as a bearer token or as the password of HTTP Basic ([roles](05-roles-and-auth.md#tokens)). `401` without a valid token, `403` without the scope. A session cookie is refused. |
| Token check | the `metrics` package imports nothing; the route has the token checked through the one function that `cmd/mirror` passes in ([architecture](06-architecture.md)) |
| Rate limit | per token: 2 requests at the same time and 12 per minute; per client address: 10 refused credentials per minute, then `429` for 5 minutes. Starting values; a scrape every 15 seconds uses 4 a minute. |
| Compression | gzip when the request asks for it |
| Setup mode | a scrape is answered before the first user exists: the token comes from the host, and a node in setup is worth watching |
| Audit log | no entry per scrape: a scrape changes nothing, and at a 15 second interval it would add 5,760 entries a day. The last use of the token is node state. Every failed credential writes a `login.fail` entry: actor `address:<client>`, no port, and the notes `port=metrics`, `method=token`, `result=failed`. A request refused while its address is locked writes `result=locked`, one entry per client address (for IPv6 its /64 prefix, as the lockout counts) and minute; the next one, or a sweep once the minute is over, carries the note `refused` with the number of requests it stands for, so a flood cannot fill the log and its size still reaches it. |
| Work per scrape | none of its own: a scrape takes the values the node holds. A sweep reads the numbers that come from the database every 15 seconds while the port is on, and the use of the cache, which reads every blob, every 5 minutes. A scrape answers `503` when the last read is older than a minute. The certificate of a port is read without renewing it. |

Create the token on the host, and give the monitoring system the CA certificate (`mirror config ca`,
[configuration](07-configuration.md#the-ca-of-mirror)):

```sh
mirror token create --kind api --name monitoring --scope metrics.read --expires 365d
```

`token-expiring` warns 14 days before the token ends. A scrape configuration with the documented settings
`authorization.credentials_file` and `tls_config.ca_file`
([scrape configuration](https://prometheus.io/docs/prometheus/latest/configuration/configuration/#scrape_config)):

```yaml
scrape_configs:
  - job_name: mirror
    scheme: https
    metrics_path: /metrics
    scrape_interval: 30s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/mirror-metrics-token
    tls_config:
      ca_file: /etc/prometheus/mirror-ca.crt
    static_configs:
      - targets: ["mirror-1.example.com:20477", "mirror-2.example.com:20477"]
```

Four alerting rules: one alert per kind for the cluster, one per node for node alerts, one for a critical alert that
was raised and ended between two scrapes, such as one acknowledged within seconds, and one for a node that does not
answer the scrape. A node whose database cannot be read answers `503`, so `MirrorDown` is the alert for that case. mirror applies its windows before it
raises an alert, so the rules need no `for`. The alert carries the kind and the severity; the status endpoint or the
dashboard names the mirror, the package, or the node.

```yaml
groups:
  - name: mirror
    rules:
      - alert: MirrorClusterAlert
        expr: max without (instance) (mirror_alerts{scope="cluster", severity!="info"}) > 0
      - alert: MirrorNodeAlert
        expr: mirror_alerts{scope="node", severity!="info"} > 0
      - alert: MirrorCriticalAlertRaised
        expr: increase(mirror_alerts_raised_total{severity="critical"}[10m]) > 0
      - alert: MirrorDown
        expr: up{job="mirror"} == 0
```
