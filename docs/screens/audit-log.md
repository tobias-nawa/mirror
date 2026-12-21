# Audit log

Searches the audit log: who pulled which version, which decision mirror made, and who changed what.

| Property | Value |
|---|---|
| Web UI | admin web UI, admin port 4477 ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | security admin and admin (scope `audit.read`). A reader and a developer have no page |
| Flow | [5. Incident response](../concepts/02-user-flows.md#5-incident-response), step 4 |
| Width | 100 columns at most |
| Rules | [decision 0027](../decisions/0027-audit-log-in-the-database.md), [agreed state and node state](../concepts/06-architecture.md#agreed-state-and-node-state) |

The frame around the page is the [layout](README.md#layout) of the web UIs.
A `!` marks something that is wrong. The page only reads: no
role can change or delete an entry ([roles and permissions](../concepts/05-roles-and-auth.md#roles-and-permissions)).
Times are UTC with seconds. Client addresses in this document are from the documentation ranges of
[RFC 5737](https://www.rfc-editor.org/rfc/rfc5737).

Built so far: the filters, the rows with `Older`, one entry, and `Check chain` for the time range of the filter.
While the check runs, its line asks the node again every second (htmx) and shows the report when it is done; while
another check runs on the node, `Check chain` opens that one. Kind and code are text fields, not lists. `User` takes
a user name, which needs `users.read` (admin), or a user id. `Export JSON Lines` is planned design: today the export
is `mirror audit export` on the host.

## Normal

Newest first, 100 entries per page.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Audit log                                                    [ Check chain ]  [ Export JSON Lines ]

From [2026-12-18 00:00]  To [__________]  Kind [all          v]  Code [all              v]
Mirror [all      v]  Package [____________]  Version [_______]  User [______]  Token [______]
Address [_______________]                                                              [ Filter ]

Chain      whole   7 entries checked   2026-12-18 03:00:00 to 11:58:02

Time                 Kind            Actor               Mirror    Package  Version  Code
2026-12-18 11:58:02  package.serve   token ci-runner-1   npm-main  vite     8.4.4    ok
2026-12-18 11:52:40  package.block   token laptop/carol  npm-main  next     16.5.2   cooldown-active
2026-12-18 11:20:13  exemption.ask   carol               npm-main  next     16.5.2
2026-12-18 10:31:55  setting.change  bob
2026-12-18 09:40:07  login           alice
2026-12-18 08:14:31  package.serve   198.51.100.7        npm-docs  react    19.2.3   ok
2026-12-18 03:00:00  feed.update     system

[ Older ]
```

## Incident: who asked for axios 1.14.1

The filter of [flow 5](../concepts/02-user-flows.md#5-incident-response), step 4. With the cooldown, the version was
never served; the rows show which machines asked for it.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Audit log

From [2026-03-31 00:00]  To [2026-04-02 00:00]  Kind [all  v]  Code [all  v]
Mirror [npm-main v]  Package [axios_______]  Version [1.14.1_]                         [ Filter ]

Time                Kind            Actor               Address         Version  Code
2026-03-31 06:02:31 policy.deny     alice                               1.14.1
                    "malicious dependency plain-crypto-js 4.2.1"
2026-03-31 03:12:44 package.block   token ci-runner-1   203.0.113.20    1.14.1   cooldown-active
2026-03-31 02:58:10 package.block   token laptop/carol  203.0.113.41    1.14.1   cooldown-active
2026-03-31 02:57:59 package.block   token laptop/carol  203.0.113.41    1.14.1   cooldown-active

4 entries
```

## One entry

The time opens the entry. A change lists each key with its old and new value; a secret shows as `(secret)`.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Audit log > 2026-12-18 10:31:55

Kind          setting.change
Actor         bob   admin web UI   192.0.2.15
Reason        "7 days for every PyPI mirror, after the incident review"
Changes       types.pypi.policy.cooldown  3d -> 7d
              mirrors.npm-internal.upstream_secret   (secret) -> (secret)
Node          node-1   sequence 48,211
Previous      sha256 5be1...e2a0
```

A pull shows the token name and id, the client address, the file, and the reason code; a pull without a token shows
the address as the actor. A call on the local socket shows `operator` and the operating system user where the
system reports it. A job of mirror shows `system`.

## Empty

```text
Time                 Kind            Actor               Mirror    Package  Version  Code

0 entries for this filter
```

## Errors

```text
! cannot read the audit log: database unavailable
! filter: "1.14.*" is not one exact version
! filter: From is after To
! Chain      broken at 2026-12-18 10:31:55   node-1   sequence 48,211
```

| Line | When |
|---|---|
| `cannot read` | the database cannot be read; the page shows no entries and no cached copy |
| `filter` | a version filter with a pattern, or a time range that ends before it starts |
| `Chain broken` | `Check chain` found an entry whose stored hash of the entry before does not match; the line names the first break |

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Filters | time range, kind, reason code, mirror, package, exact version, user, token id, client address | the request | `listAuditEntries`, scope `audit.read`; reading writes no entry |
| Rows | time, kind, actor, mirror, package, version, code; the address column when an address filter or a pull is shown | the audit log table | the time opens the entry |
| Actor | a user, a token with its name and owner, `operator` with the operating system user, a client address for a pull without a token, or `system` | the entry | |
| Reason | the reason a person wrote for the change | the entry | |
| `Older`, `Newer` | the next page of 100 | the cursor of the page | no total count: counting costs as much as reading |
| One entry | every field: kind, actor, port, client address, mirror, package, version, file, code, the code a dry run did not apply, reason, changes, node, sequence number, hash of the entry before, id | the entry | `getAuditEntry`; an alert id opens the alert |
| `Check chain`, Chain | after `Check chain`: whether the hash chain of the entries in the time range of the filter is whole: count and range, or `!` and `danger` at the first break | each entry and the hash of the entry before it | scope `audit.read`, security admin and admin; changes nothing |
| `Export JSON Lines` | a download of the entries of the filter, one JSON object per line, every field of one entry with the hash of the entry before | the audit log table | scope `audit.read`, security admin and admin |

- The audit log is never evicted, and the code has no function that changes or deletes an entry
  ([fixed rules](../concepts/09-storage-and-cache.md#fixed-rules), rule 7).
- A served file has its entry before the first byte is sent, so every row with `package.serve` is a file that left
  mirror.
- The kinds in the mockups (`package.serve`, `package.block`, `setting.change`, and others) are examples; the list
  of kinds is owned by the audit log package (`docs/concepts/06-architecture.md`).
- The export is the copy that survives a lost or changed database
  ([decision 0027](../decisions/0027-audit-log-in-the-database.md)). A break in the chain is the sign of a changed
  database.

## Text keys

| Key | English |
|---|---|
| `audit-log.title` | Audit log |
| `audit-log.check-chain` | Check chain |
| `audit-log.from` | From |
| `audit-log.to` | To |
| `audit-log.kind` | Kind |
| `audit-log.code` | Code |
| `audit-log.mirror` | Mirror |
| `audit-log.package` | Package |
| `audit-log.version` | Version |
| `audit-log.user` | User |
| `audit-log.token` | Token |
| `audit-log.address` | Address |
| `audit-log.filter` | Filter |
| `audit-log.all` | all |
| `audit-log.time` | Time |
| `audit-log.actor` | Actor |
| `audit-log.older` | Older |
| `audit-log.count` | <count> entries |
| `audit-log.none` | 0 entries for this filter |
| `audit-log.filter-refused` | filter: <reason> |
| `audit-log.time-format` | filter: From and To take a time like 2026-12-18 14:05 in UTC |
| `audit-log.user-or-token` | filter: one of User and Token |
| `audit-log.no-user` | filter: no user <name>; a security admin filters by the user id |
| `audit-log.actor-name` | <name> |
| `audit-log.actor-token` | token <name> |
| `audit-log.actor-operator` | operator <name> |
| `audit-log.actor-system` | system |
| `audit-log.file` | File |
| `audit-log.would-block` | Dry run code |
| `audit-log.reason` | Reason |
| `audit-log.changes` | Changes |
| `audit-log.node` | Node |
| `audit-log.sequence` | sequence <seq> |
| `audit-log.previous` | Previous |
| `audit-log.hash` | Hash |
| `audit-log.id` | Id |
| `audit-log.chain` | Chain |
| `audit-log.chain-running` | checking: <count> entries so far |
| `audit-log.chain-whole` | whole   <count> entries checked   <from> to <to> |
| `audit-log.chain-broken` | broken at <time>   <node>   sequence <seq>: <problem> |
| `audit-log.chain-failed` | check failed: <reason> |
| `audit-log.not-checked` | chain not checked: <reason> |
