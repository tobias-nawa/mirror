# Audit log

Searches the audit log: who pulled which version, which decision mirror made, and who changed what.

| Property | Value |
|---|---|
| Web UI | admin web UI, admin port 4477 ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | security admin and admin (scope `audit.read`). A reader and a developer have no page |
| Flow | [5. Incident response](../concepts/02-user-flows.md#5-incident-response), step 4 |
| Width | 100 columns at most |
| Rules | [decision 0027](../decisions/0027-audit-log-in-the-database.md), [agreed state and node state](../concepts/06-architecture.md#agreed-state-and-node-state) |

The frame around the page is the shared layout of the web UIs, issue
[#19](https://github.com/tobias-nawa/mirror/issues/19). A `!` marks something that is wrong. The page only reads: no
role can change or delete an entry ([roles and permissions](../concepts/05-roles-and-auth.md#roles-and-permissions)).
Times are UTC with seconds. Client addresses in this document are from the documentation ranges of
[RFC 5737](https://www.rfc-editor.org/rfc/rfc5737).

## Normal

Newest first, 100 entries per page.

```text
mirror admin   Audit log                                                   alice  security-admin
----------------------------------------------------------------------------------------------------
From [2026-12-18 00:00]  To [__________]  Kind [all          v]  Code [all              v]
Mirror [all      v]  Package [____________]  Version [_______]  User [______]  Token [______]
Address [_______________]                                                                [Filter]

Time                 Kind            Actor               Mirror    Package  Version  Code
2026-12-18 11:58:02  package.serve   token ci-runner-1   npm-main  vite     8.4.4    ok
2026-12-18 11:52:40  package.block   token laptop/carol  npm-main  next     16.5.2   cooldown-active
2026-12-18 11:20:13  exemption.ask   carol               npm-main  next     16.5.2
2026-12-18 10:31:55  setting.change  bob
2026-12-18 09:40:07  login           alice
2026-12-18 08:14:31  package.serve   198.51.100.7        npm-docs  react    19.2.3   ok
2026-12-18 03:00:00  feed.update     system

[Older]
----------------------------------------------------------------------------------------------------
```

## Incident: who asked for axios 1.14.1

The filter of [flow 5](../concepts/02-user-flows.md#5-incident-response), step 4. With the cooldown, the version was
never served; the rows show which machines asked for it.

```text
mirror admin   Audit log                                                   alice  security-admin
----------------------------------------------------------------------------------------------------
From [2026-03-31 00:00]  To [2026-04-02 00:00]  Kind [all  v]  Code [all  v]
Mirror [npm-main v]  Package [axios_______]  Version [1.14.1_]                           [Filter]

Time                Kind            Actor               Address         Version  Code
2026-03-31 06:02:31 policy.deny     alice                               1.14.1
                    "malicious dependency plain-crypto-js 4.2.1"
2026-03-31 03:12:44 package.block   token ci-runner-1   203.0.113.20    1.14.1   cooldown-active
2026-03-31 02:58:10 package.block   token laptop/carol  203.0.113.41    1.14.1   cooldown-active
2026-03-31 02:57:59 package.block   token laptop/carol  203.0.113.41    1.14.1   cooldown-active

4 entries
----------------------------------------------------------------------------------------------------
```

## One entry

The time opens the entry. A change lists each key with its old and new value; a secret shows as `(secret)`.

```text
mirror admin   Audit log > 2026-12-18 10:31:55                             alice  security-admin
----------------------------------------------------------------------------------------------------
Kind          setting.change
Actor         bob   admin web UI   192.0.2.15
Reason        "7 days for every npm mirror, after the incident review"
Changes       types.npm.policy.cooldown   3d -> 7d
              mirrors.npm-internal.upstream_secret   (secret) -> (secret)
Node          node-1   sequence 48,211
Previous      sha256 5be1...e2a0
----------------------------------------------------------------------------------------------------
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
```

| Line | When |
|---|---|
| `cannot read` | the database cannot be read; the page shows no entries and no cached copy |
| `filter` | a version filter with a pattern, or a time range that ends before it starts |

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Filters | time range, kind, reason code, mirror, package, exact version, user, token id, client address | the request | `listAuditEntries`, scope `audit.read`; reading writes no entry |
| Rows | time, kind, actor, mirror, package, version, code; the address column when an address filter or a pull is shown | the audit log table | the time opens the entry |
| Actor | a user, a token with its name and owner, `operator` with the operating system user, a client address for a pull without a token, or `system` | the entry | |
| Reason | the reason a person wrote for the change | the entry | |
| `Older`, `Newer` | the next page of 100 | the cursor of the page | no total count: counting costs as much as reading |
| One entry | every field: kind, actor, port, client address, mirror, package, version, file, code, the code a dry run did not apply, reason, changes, node, sequence number, hash of the entry before, id | the entry | `getAuditEntry`; an alert id opens the alert |

- The audit log is never evicted, and the code has no function that changes or deletes an entry
  ([fixed rules](../concepts/09-storage-and-cache.md#fixed-rules), rule 7).
- A served file has its entry before the first byte is sent, so every row with `package.serve` is a file that left
  mirror.
- The kinds in the mockups (`package.serve`, `package.block`, `setting.change`, and others) are examples; the list
  of kinds is owned by the audit log package (`docs/concepts/06-architecture.md`).

## Open decisions

| Decision | Options | Recommendation |
|---|---|---|
| Export from the web UI | a. no export on the page, the admin API only; b. a download of the filtered entries as JSON Lines | b, once [decision 0027](../decisions/0027-audit-log-in-the-database.md) has its follow-up on export: the export is the protection against a lost or changed database |
| Check of the hash chain | a. none on the page; b. a line that shows whether the chain of the shown entries is whole, with `!` at the first break | b: every entry carries the hash of the one before it, and a break is the sign of a changed database |
