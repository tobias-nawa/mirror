# Alerts and metrics

Which conditions raise an alert, where an alert shows, how a monitoring system reads the state of mirror, and which
numbers mirror reports. This is the planned design; the binary only prints its version today.

mirror offers its alerts and numbers for a monitoring system to read and sends nothing itself
([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)). The terms are those of
[the overview](01-overview.md).

| Place | Shows | Who reads it |
|---|---|---|
| Admin web UI | the active alerts on the dashboard, with the action to acknowledge | security admins and admins |
| Terminal UI | the active alerts on the status page (issue [#111](https://github.com/tobias-nawa/mirror/issues/111)) | the operator of the host |
| Log | one line when an alert is raised, changes its severity, is cleared, or is acknowledged, at the level `error`, `warn`, or `info` by severity | whoever reads the log of the service |
| Status endpoint | the active alerts and the state of each check, as JSON, on the admin port | a monitoring system with a token with the scope `status.read` |
| Metrics port | the number of active alerts per code, and the numbers below, in the OpenMetrics text format | a monitoring system with a token with the scope `metrics.read` |

The user web UI shows no alert. The bare `/livez` and `/readyz` carry no alert and no other information
([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)).

## The alert model

An alert is a record of a condition that needs a person. Each one has these fields:

| Field | Content |
|---|---|
| id | random, unique in the cluster |
| code | stable, kebab-case. Where a reason code of [the policy model](04-policy-model.md) names the same condition, the alert has that code: `hash-mismatch`, `feed-unavailable`, `upstream-unavailable`, `storage-full`, `audit-unavailable`, `no-quorum`. |
| severity | `critical`, `warning`, or `info` |
| scope | `node`: the condition is on one node. `cluster`: the condition is in the agreed state, and every node shows the alert. |
| node | the name of the node that raised it |
| subject | what the alert is about, from a fixed list of fields per code: mirror, package type, package, version, file, hash, port, certificate, token id, node, value, limit |
| raised | the time it was raised |
| last seen | the time the condition was last seen, and the count of events that were folded into the alert |
| cleared, acknowledged | the time it ended, and how |
| audit entry | the id of the audit log entry of the raise |
| message | one line in English: what happened, why, and what to do ([style](../contribute/style.md#error-messages-and-screen-text)) |

- One alert is active per code and subject. A new event with the same code and subject while it is active raises the
  count and the last-seen time. After it ended, the next event raises a new alert.
- An alert that changes its severity keeps its id. It never goes down a level: it stays at the higher level until it
  is cleared.
- Raising, a change of severity, clearing, and acknowledging each write an audit log entry
  ([decision 0027](../decisions/0027-audit-log-in-the-database.md)). The alert points to the entry of the event that
  raised it; that entry names the user, the token, or the client address where there is one.

### Severities

| Severity | Meaning | Who reacts |
|---|---|---|
| `critical` | mirror blocks or refuses requests now, or a security control fired | a person now, also at night |
| `warning` | something fails within days unless a person acts, or a safety margin is gone | a person on the next working day |
| `info` | a setting that opens a strict default is in force, or a fact a person should see once | nobody is called; the screens and the metrics show it |

Three levels match the three ways a team routes an alert: call someone, open a ticket, show it. The choice is
[open decision 1](#1-severities).

### How an alert ends

| Way | Applies to | Rule |
|---|---|---|
| Automatic | conditions with a state that mirror can measure again: a full disk, an old feed, an unreachable node | The alert ends when the clear condition of its row holds. Acknowledging it hides nothing: it stays active while the condition lasts. |
| Acknowledgment | events that happened at one moment and may be an attack: a changed hash, a login as the break-glass admin, an opened cluster port | The alert stays active until a person acknowledges it, also when nothing happens after the event. |

- An acknowledgment is a change of the agreed state, as a command with the person as the actor
  ([architecture](06-architecture.md)). It reaches every node, and it can carry a note.
- An acknowledgment lifts nothing. A version with `hash-mismatch` stays blocked, and a release stays in force.
- Who may acknowledge is [open decision 6](#6-who-may-acknowledge).

### Windows and hysteresis

A load or a capacity is never judged from the value of one moment. mirror samples each measured value once a minute.
The windows and margins below are starting values, and a test moves each value across its threshold.

- A measured alert is raised when its raise condition held in every sample of its raise window.
- It is cleared when its clear condition held in every sample of its clear window. The clear condition has a margin
  against the raise condition, so a value near the threshold does not raise and clear in turns.
- An event raises at once. A state that mirror sets itself, such as a setting or a block, raises and clears at once.

### What an alert never contains

A secret, the secret or hash of a token, a password, the content of a key file, a file path, a user name, a client
address, or text from an upstream response. A file is named by its name in the package and by its hash, never by its
place on disk. The audit log entry that the alert points to holds the user, the token id, and the client address, for
a reader with `audit.read` ([roles](05-roles-and-auth.md)).

## Alerts

Every alert that the concept documents and the decision records name. The column "Ack" says whether the alert needs
an acknowledgment.

### Security events

| Code | Severity | Scope | Raised when | Cleared when | Ack |
|---|---|---|---|---|---|
| `hash-mismatch` | critical | cluster | a file arrives with another hash than the hash record of its name and version (check 4 of the [policy model](04-policy-model.md), the [write path](09-storage-and-cache.md#write-path)) | acknowledged; the version stays blocked | yes |
| `blob-damaged` | warning | node | the scrub or a serve finds a blob whose bytes do not match its name ([on a mismatch](09-storage-and-cache.md#on-a-mismatch)); the subject says whether the fetch again repaired it | acknowledged | yes |
| `blob-missing` | warning | node | a database entry has no file ([scrub](09-storage-and-cache.md#scrub)) | acknowledged | yes |
| `tag-moved` | warning | cluster | an OCI tag points to another digest than the one recorded ([security defaults](03-security-defaults.md)) | acknowledged; what a client gets is decided with issue [#36](https://github.com/tobias-nawa/mirror/issues/36) | yes |
| `malware-release` | warning | cluster | a release of a version that the feed reports comes into force ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) | acknowledged | yes |
| `own-approval` | warning | cluster | a security admin or an admin approved an own request with `policy.approve_own_request` ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) | acknowledged | yes |
| `break-glass-login` | critical | cluster | any login attempt as the break-glass admin, failed or not ([roles](05-roles-and-auth.md#break-glass-admin)) | acknowledged | yes |
| `cluster-port-opened` | warning | node | an operator opened the cluster port ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) | acknowledged | yes |
| `failover-address-conflict` | critical | node | another host answers for the failover address ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)) | acknowledged, after no other host answered for 10 minutes | yes |

### Serving stops

| Code | Severity | Scope | Raised when | Cleared when | Ack |
|---|---|---|---|---|---|
| `no-quorum` | critical | node | this node held no fresh confirmation for 10 seconds and answers no package request ([decision 0037](../decisions/0037-a-node-serves-only-with-a-fresh-confirmation.md)); never on a single node | it held a confirmation for 60 seconds | no |
| `feed-unavailable` | critical | cluster | the newest feed data is older than `feed.max_age`, so every version is blocked ([security defaults](03-security-defaults.md)) | a feed update succeeded | no |
| `storage-full` | critical | node | the cache limits cannot be met and a file could not be stored ([when the limits cannot be met](09-storage-and-cache.md#when-the-limits-cannot-be-met)) | a file can be stored again; a failed store within 10 minutes after that reopens the same alert | no |
| `audit-unavailable` | critical | node | an audit log entry could not be written, so the request failed | entries were written for 5 minutes without a failure | no |

### Upkeep and capacity

| Code | Severity | Scope | Raised when | Cleared when | Ack |
|---|---|---|---|---|---|
| `feed-update-failed` | warning | cluster | every feed update of the last 60 minutes failed | a feed update succeeded | no |
| `upstream-unavailable` | warning | node | for 5 minutes every request of a mirror to its upstream failed as "down" ([stale metadata](09-storage-and-cache.md#stale-metadata-when-an-upstream-is-down)), with at least 3 requests | requests succeeded for 5 minutes, none failed | no |
| `stale-metadata` | warning | node | a mirror serves metadata past its lifetime under `cache.stale_if_down` | the metadata was fetched again | no |
| `disk-low` | warning | node | for 15 minutes the volume of the database had less free space than twice the size of the database, or 1 GiB if that is more. A migration writes one copy of the database first ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)). | free space above 1.25 times that limit for 15 minutes | no |
| `scrub-slow` | warning | node | a pass of the scrub did not finish within `cache.scrub_interval` | a pass finished within the interval | no |
| `certificate-expiring` | warning; critical 7 days before | node | a server certificate of a port expires within 30 days: a certificate of the operator, or one of the CA of mirror that was not renewed | a certificate valid for more than 30 days is in use | no |
| `ca-expiring` | warning; critical 30 days before | node | the CA certificate of mirror expires within 180 days. Every client needs the new CA certificate, so the warning comes early. | a CA certificate valid for more than 180 days is in use | no |
| `token-expiring` | warning | cluster | a machine token expires within 14 days ([roles](05-roles-and-auth.md#tokens)) | the token was rotated or revoked, or 7 days after it expired | no |
| `backup-failed` | warning | node | planned with the backups of issue [#103](https://github.com/tobias-nawa/mirror/issues/103): a backup that mirror writes while it runs failed | the next backup succeeded | no |
| `backup-old` | warning | node | planned with issue [#103](https://github.com/tobias-nawa/mirror/issues/103): the newest backup is older than the limit that issue sets | a backup was written | no |
| `migration-pending` | warning | cluster | every node runs a version with a migration of the agreed state, and the step that finishes the upgrade waits for a person (issues [#103](https://github.com/tobias-nawa/mirror/issues/103), [#110](https://github.com/tobias-nawa/mirror/issues/110)). On a single node a pending migration stops the start and is never an alert. | the upgrade is finished | no |
| `update-available` | info | node | the daily check finds a newer signed release ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)) | the node runs that version or a newer one | no |
| `capacity-short` | warning | cluster | the other nodes could not carry the peak load after the loss of one node, see [capacity](#capacity-after-the-loss-of-a-node) | see there | no |

A cache at `cache.max_size` is no alert: it evicts, which is its job. The alerts are the full disk (`storage-full`)
and too little room for the database (`disk-low`).

### Settings that open a strict default

Each of these is a choice of the operator. The alert keeps it visible on the screens and in the metrics and calls
nobody.

| Code | Severity | Scope | Raised when | Cleared when | Ack |
|---|---|---|---|---|---|
| `pull-without-token` | info | node | a mirror with `mirrors.<name>.pull_without_token` is served on an address that is not loopback ([security defaults](03-security-defaults.md)) | the setting is off, or the repository port listens on loopback only | no |
| `plain-http` | info | node | a port has `tls = "off"` ([decision 0019](../decisions/0019-tls-on-by-default.md)) | the port uses TLS | no |
| `upstream-plain-http` | info | cluster | a mirror has `mirrors.<name>.upstream_plain_http` ([config reference](../use/config-reference.md#settings-that-open-a-strict-default)) | the setting is off | no |

### Cluster

Cluster mode is defined with issue [#110](https://github.com/tobias-nawa/mirror/issues/110); that document owns these
conditions, and the values here are starting values. None of them is raised on a single node.

| Code | Severity | Scope | Raised when | Cleared when | Ack |
|---|---|---|---|---|---|
| `cluster-no-spare` | warning; info with two full nodes | cluster | the cluster can lose no node: a voting node is down, or there are two full nodes ([decision 0036](../decisions/0036-mirror-assigns-the-kinds-of-nodes.md)) | the cluster can lose a node | no |
| `cluster-even` | warning | cluster | the number of voting nodes was even for 10 minutes: a change is stuck halfway | the number is odd | no |
| `node-unreachable` | warning after 5 minutes; critical after 24 hours | cluster | a member had no contact with the leader | contact for 5 minutes, or the member was removed | no |
| `node-behind` | info | cluster | a node joined or returned and has not caught up | it caught up | no |
| `version-skew` | warning | cluster | nodes ran different versions for 24 hours, or a node is too old or too new to join | all nodes run versions that work together | no |
| `leader-unstable` | warning | cluster | the leader changed more than 3 times within one hour | at most one change in the last hour | no |
| `link-slow` | warning | cluster | the median round trip between two voting nodes over 5 minutes was above 50 ms | below 40 ms for 15 minutes | no |
| `site-majority` | warning | cluster | all voting nodes are at one site while full nodes exist at another | the voting nodes span the sites | no |
| `single-copy` | warning | cluster | one voting node and no standby: one disk holds the agreed state | a standby or a second voting node exists | no |
| `recovered` | critical | cluster | an operator forced a recovery after the majority was lost for good | an admin acknowledged it after reviewing the changes the recovery lists | yes |

## Capacity after the loss of a node

`capacity-short` says that the cluster could not carry its peak load if one node failed. It uses bytes sent on the
repository port: every serve hashes the whole blob before it sends it
([fixed rule 4](09-storage-and-cache.md#fixed-rules)), so CPU time and disk reads grow with bytes, not with requests.

| Value | Measured as |
|---|---|
| Load | bytes sent on the repository port per second, summed over the serving nodes, as an average over 5 minutes |
| Peak | the highest load of the last 7 days |
| Capacity of a node | the bytes per second the node can send: [open decision 5](#5-capacity-of-a-node) |
| Condition | the peak is larger than the sum of the capacities of all serving nodes, minus the largest one |

- mirror evaluates the condition once an hour. The alert is raised when it held at 3 evaluations in a row, and
  cleared when the peak was below 90% of that sum at 3 evaluations in a row.
- It is not evaluated with fewer than 2 serving nodes, or with less than 24 hours of measurements.

## The status endpoint

`GET /api/v1/status` on the admin port. Issue [#17](https://github.com/tobias-nawa/mirror/issues/17) defines the
admin API and may move the path within `/api/v1`.

| Rule | Value |
|---|---|
| Credential | a token with the scope `status.read` ([roles](05-roles-and-auth.md)). A logged-in security admin or admin sees the same content on the dashboard of the admin web UI. |
| Answer | `200` with `application/json` whenever the node can answer, also when it reports a critical alert. A monitoring system then tells "mirror is down" (no answer) from "mirror reports a problem" (the body). |
| Errors | `401` without a valid token, `403` without the scope, as problem details ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)) like every admin API error |
| Caching | `Cache-Control: no-store` |
| Size | at most 500 alerts, the most severe first, then the oldest; `truncated` says that more exist. The metrics count all of them. |
| Content | the cluster alerts, and the node alerts of this node. A monitoring system asks every node. |

The admin API also lists the alerts that ended, with a token with `status.read`; issue
[#17](https://github.com/tobias-nawa/mirror/issues/17) defines that route. Where an acknowledgment is made is
[open decision 6](#6-who-may-acknowledge).

```json
{
  "format": 1,
  "time": "2026-12-18T14:05:00Z",
  "node": {"id": "4f7c2a91d0e3", "name": "mirror-1", "version": "1.0.0", "serving": true},
  "state": "critical",
  "checks": [
    {"check": "integrity", "state": "critical", "since": "2026-12-18T13:58:40Z"},
    {"check": "feed", "state": "ok", "since": "2026-12-17T02:00:11Z"}
  ],
  "alerts": [
    {"id": "a8c41f0e2b77", "code": "hash-mismatch", "severity": "critical", "scope": "cluster",
     "node": "mirror-1", "check": "integrity", "needs_ack": true, "count": 2,
     "raised": "2026-12-18T13:58:40Z", "last_seen": "2026-12-18T14:01:02Z", "audit_entry": "1-48213",
     "subject": {"mirror": "npm-main", "type": "npm", "package": "lodash", "version": "4.18.1",
                 "file": "lodash-4.18.1.tgz", "hash": "sha256:9f86d0...", "found": "sha256:2c26b4..."},
     "message": "lodash 4.18.1 on npm-main has another hash than its record and stays blocked. Compare, then ack."}
  ],
  "truncated": false
}
```

| Field | Content |
|---|---|
| `format` | the version of this shape: fields are only added within one version |
| `node` | id, name, version of mirror, and whether this node may answer package requests now |
| `state` | the most severe state of all checks |
| `checks` | every check, always in the list, with its state (`ok`, `info`, `warning`, `critical`, or `off`) and the time of its last change |
| `alerts` | the active alerts, with the fields of [the alert model](#the-alert-model); time values in RFC 3339, UTC. Never what [an alert never contains](#what-an-alert-never-contains), a setting, or a secret reference. |

A check takes the most severe state of its active alerts. `off` means the check does not run, such as `update` with
`update.check = false`.

| Check | Alert codes |
|---|---|
| `serving` | `no-quorum` |
| `integrity` | `hash-mismatch`, `blob-damaged`, `blob-missing`, `tag-moved` |
| `access` | `break-glass-login`, `own-approval`, `malware-release`, `token-expiring`, `pull-without-token`, `plain-http`, `upstream-plain-http` |
| `feed` | `feed-unavailable`, `feed-update-failed` |
| `upstreams` | `upstream-unavailable`, `stale-metadata` |
| `storage` | `storage-full`, `disk-low`, `scrub-slow` |
| `database` | `audit-unavailable`, `backup-failed`, `backup-old`, `migration-pending` |
| `certificates` | `certificate-expiring`, `ca-expiring` |
| `update` | `update-available` |
| `cluster` | the codes of [Cluster](#cluster), `cluster-port-opened`, `failover-address-conflict`, `capacity-short` |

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
- Values are read at the scrape; no timer runs to compute a metric. No metric names a package, a user, a token, or
  a client address ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)).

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
mirror_check{check="feed",mirror_check="warning"} 0
mirror_check{check="feed",mirror_check="critical"} 0
# TYPE mirror_alerts gauge
mirror_alerts{code="hash-mismatch",severity="critical",scope="cluster"} 1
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
| `mirror_package_requests` | counter | | `type`, `kind`, `code` | package requests by the answer: `ok`, or the reason or error code of the [policy model](04-policy-model.md) |
| `mirror_decisions` | counter | | `type`, `code` | decisions for one version; a metadata request makes one per listed version |
| `mirror_logins` | counter | | `port`, `method`, `result` | login attempts; `method` is `local`, `oidc`, or `break-glass`; `result` is `ok`, `failed`, or `locked` |

Cache, storage, and database:

| Name | Type | Unit | Labels | Counts |
|---|---|---|---|---|
| `mirror_cache_size_bytes` | gauge | bytes | none; `mirror` by [open decision 2](#2-a-mirror-name-as-a-label) | bytes of all blobs, each blob once |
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
| `mirror_upstream_requests` | counter | | `type`, `result`; `mirror` by [open decision 2](#2-a-mirror-name-as-a-label) | `ok`, `not-found`, `status-5xx`, `timeout`, `connect`, `tls`, `address-refused`, `size-limit` |
| `mirror_upstream_request_duration_seconds` | histogram | seconds | `type` | time to the last byte of an upstream response |
| `mirror_upstream_received_bytes` | counter | bytes | `type` | bytes received from upstreams |
| `mirror_feed_update_timestamp_seconds` | gauge | seconds | | time of the newest feed data that mirror read; the feed age is the scrape time minus this |
| `mirror_feed_max_age_seconds` | gauge | seconds | | `feed.max_age` |
| `mirror_feed_updates` | counter | | `result` | `ok`, `failed` |
| `mirror_certificate_expiry_timestamp_seconds` | gauge | seconds | `certificate` | end of validity: `ca`, `repository`, `user`, `admin`, `metrics` |
| `mirror_tokens_expiring` | gauge | | | machine tokens that expire within 14 days |

Node, cluster, and alerts:

| Name | Type | Unit | Labels | Counts |
|---|---|---|---|---|
| `mirror_build` | info | | `version`, `go_version` | the version of this node |
| `mirror_start_timestamp_seconds` | gauge | seconds | | start of the process |
| `mirror_cpu_seconds` | counter | seconds | | CPU time of the process; the capacity estimate uses it |
| `mirror_runtime_memory_bytes` | gauge | bytes | | memory the Go runtime holds from the system |
| `mirror_serving` | gauge | | | 1 while this node may answer package requests, else 0 ([decision 0037](../decisions/0037-a-node-serves-only-with-a-fresh-confirmation.md)) |
| `mirror_cluster_confirmation_age_seconds` | gauge | seconds | | age of the freshest confirmation this node holds |
| `mirror_cluster_nodes` | gauge | | `kind`, `state` | members; `kind` is `voting`, `standby`, or `serve-only`; `state` is `reachable`, `unreachable`, or `behind` |
| `mirror_cluster_can_lose_nodes` | gauge | | | how many nodes the cluster can lose ([decision 0036](../decisions/0036-mirror-assigns-the-kinds-of-nodes.md)) |
| `mirror_cluster_leader` | gauge | | | 1 on the leader, else 0 |
| `mirror_cluster_leader_changes` | counter | | | changes of the leader that this node saw |
| `mirror_cluster_round_trip_seconds` | gauge | seconds | `node` | median round trip over 5 minutes to each other voting node |
| `mirror_alerts` | gauge | | `code`, `severity`, `scope` | active alerts per code and severity |
| `mirror_alerts_raised` | counter | | `code` | alerts raised since the start |
| `mirror_check` | stateset | | `check` | the state of each check of the status endpoint |

- The cluster families are planned with issue [#110](https://github.com/tobias-nawa/mirror/issues/110). A single node
  exposes them too: one reachable voting node, which is the leader and can lose no node.
- `mirror_alerts` has one series for each code and each severity that code can have, always, with 0 when no alert is
  active. A missing series then means a missing scrape, not a quiet node. A gauge carries the count and the severity;
  a stateset has one label for all its states, so it could not carry a severity per code. The checks have a fixed set
  of states, which is what a stateset is for.
- A cluster alert shows on every node. A monitoring system takes the maximum over the nodes, as in the rule below.

### Cardinality

| Label | Values | Count |
|---|---|---|
| `port` | `repository`, `user`, `admin`, `metrics` | 4 |
| `type` | the package types of the [config reference](../use/config-reference.md#package-types) | 11 |
| `code` | the codes of the [policy model](04-policy-model.md) on request families; the alert codes on alert families | about 25; about 40 |
| `node` | the names of the other voting nodes | at most 6 |
| `class`, `kind`, `reason`, `result`, `method`, `finding`, `volume`, `certificate`, `check`, `severity`, `scope`, `state` | fixed on this page | 10 or fewer each |

- Every label value comes from a set that the code or the config file fixes.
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
| Audit log | no entry per scrape: a scrape changes nothing, and at a 15 second interval it would add 5,760 entries a day. The last use of the token is node state. Every refused credential writes an entry. |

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

Two alerting rules: one alert per code for the cluster, one per node for node alerts. mirror applies its windows
before it raises an alert, so the rules need no `for`.

```yaml
groups:
  - name: mirror
    rules:
      - alert: MirrorClusterAlert
        expr: max without (instance) (mirror_alerts{scope="cluster", severity!="info"}) > 0
      - alert: MirrorNodeAlert
        expr: mirror_alerts{scope="node", severity!="info"} > 0
```

## Open decisions

### 1. Severities

| Option | Trade-off |
|---|---|
| a. `critical`, `warning`, `info` | One level per route: call someone, open a ticket, show it. `info` keeps settings visible without calling anyone. |
| b. `critical` and `warning` only | Fewer choices. The settings that open a strict default would then call someone daily, or not be alerts at all. |
| c. Four levels, with a level above `critical` for a security event | Splits "serving stops" from "attack possible". Teams route both the same way at night. |

Recommendation: a.

### 2. A mirror name as a label

A mirror name is chosen by an admin, bounded by the config (1 to 63 characters of `a-z`, `0-9`, `-`), and not a
secret. [Decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md) forbids a package, a user,
a token, and a client address; a mirror name is none of these. It can still name an internal project, such as
`npm-project-x`, and a metrics token is a weaker credential than an admin login.

| Option | Trade-off |
|---|---|
| a. Never a label | The monitoring system sees that npm upstreams fail, not which one. The status endpoint names it. |
| b. A label on `mirror_upstream_requests` and `mirror_cache_size_bytes` only | Shows which upstream fails and which mirror fills the cache. 50 mirrors add about 450 series. Histograms and decisions stay per package type. |
| c. A label on every family with a package type | Most detail; with 50 mirrors the histograms alone add about 750 series, and the limit of 2,000 is gone. |

Recommendation: b. An outage is per upstream, and an operator who reads the metrics has set the names.

### 3. Histogram buckets

| Option | Trade-off |
|---|---|
| a. One set for every duration, in seconds: 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300 | 15 series per label set with `+Inf`. Families can be compared. A file of several GB takes minutes, so the set ends at 5 minutes. |
| b. A set per family | Fits each family better; families cannot be compared, and each set is one more choice to keep. |
| c. A set that ends at 10 seconds | Fewer series; every large download lands in `+Inf`. |

Recommendation: a. Buckets are cumulative and need a `+Inf` bucket
([OpenMetrics](https://prometheus.io/docs/specs/om/open_metrics_spec/)). A changed set breaks stored queries, so it
changes only with a new metric name.

### 4. Sending alerts later

Decided for now: mirror sends nothing
([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)). Sending needs its own record.
What it would need:

| Need | Web hook | Mail |
|---|---|---|
| Connection | through the SSRF-safe client in `upstream`; a receiver on a private address named as an exact host, as `mirrors.<name>.upstream_private_host` does | the same, to an SMTP server, with STARTTLS required |
| Secret | a reference (`file:` or `env:`) for the signing secret or the token; never in the config file or the payload | a reference for the SMTP password |
| Payload | the alert object of the status endpoint, signed with HMAC-SHA256 so the receiver can verify it | the message line and a link to the admin web UI |
| Failure | retries with growing waits, a queue with a limit, and an alert `delivery-failed` that the status endpoint and the metrics show | the same |
| Volume | one message per raise and clear, grouped per code within one minute | the same |

Recommendation: a web hook first, and only when a team without a monitoring system asks for it. Mail stays outside
mirror: the receiver of the web hook can send it.

### 5. Capacity of a node

| Option | Trade-off |
|---|---|
| a. Estimated: the bytes per second the node sent in its busiest 5 minutes of 7 days, divided by its share of CPU time in those 5 minutes, times 0.8 | No setting. Assumes that CPU is the limit; a slow network or disk is not seen. |
| b. Set by the operator per node, from a load test | Exact for the measured setup. Without a value there is no warning, and the value gets old with the hardware. |
| c. a, with b as an override | Both; one more setting. |

Recommendation: a. Hashing every served blob makes CPU the first limit, and the warning then works without a setting.

### 6. Who may acknowledge

| Option | Trade-off |
|---|---|
| a. A person only: a security admin or an admin in the admin web UI, or the operator with a command on the local socket. No token scope and no route of the admin API. | An alert of a security event is read by a person, as an approval is decided by one. A script cannot clear what nobody read. |
| b. Also a token with a new scope `alerts.ack`, on a route of the admin API | A ticket system can close the alert. A leaked token hides an attack. |

Recommendation: a. The security events go to a security admin or an admin; `cluster-port-opened`,
`failover-address-conflict`, and `recovered` go to an admin or the operator. [Roles](05-roles-and-auth.md) then gets
no new scope, and the row "Acknowledge an alert" of [configuration](07-configuration.md) names the command on the
local socket (issue [#100](https://github.com/tobias-nawa/mirror/issues/100)) in place of the admin API.
