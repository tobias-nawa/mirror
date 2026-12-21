# Exemptions

Lets a developer ask for an exemption and follow the request, and lets a security admin approve, reject, shorten, or
revoke one.

| Property | Value |
|---|---|
| Web UI | user web UI, user port 5477: one's own requests. Admin web UI, admin port 4477: every request and every exemption ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | user web UI: developer and higher (scope `exemptions.request`). Admin web UI: security admin and admin (scope `exemptions.approve`). A reader has no page: the navigation has no entry, and the address answers 403 |
| Flow | [4. A version is blocked](../concepts/02-user-flows.md#4-a-version-is-blocked), steps 4 to 8 |
| Width | 100 columns at most |
| Rules | [entries and exemptions](../concepts/04-policy-model.md#entries-and-exemptions), [roles and permissions](../concepts/05-roles-and-auth.md#roles-and-permissions) |

The frame around the page is the [layout](README.md#layout) of the web UIs.
A `!` marks something that is wrong.
The current time is 2026-12-18 12:00 UTC. `next` 16.5.2 was published 2026-12-15 18:55:01 UTC, and its cooldown on
`npm-main` ends 2026-12-18 18:55:01 UTC ([policy model, examples](../concepts/04-policy-model.md#examples)).

Built so far: on the user web UI the own requests, `Ask`, and `Withdraw` at `/exemptions` and `/exemptions/ask`; on
the admin web UI the open requests, the exemptions in force, the closed requests of the last 30 days, the decision
at `/exemptions/requests/<id>`, `Shorten` and `Revoke` at `/exemptions/in-force/<id>/...`, and `Add exemption` at
`/exemptions/new`. Each change sends the ETag the page read, so a decision of another person in between is refused.
Not built yet: the line `Block` of the form with the current decision, the lines `Published`, `Cooldown`, `Feed`,
and `Files` of the decision, the expiry filled in with the end of the cooldown, the column `Until` of the own
requests, and the expired and revoked exemptions under `Closed`.

## User web UI: own requests

The developer `carol` asked for `next` 16.5.2 from `blocked-page`.

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

Exemptions

My requests   3                                                               [ Ask for one... ]

Asked             Mirror     Package   Version  Code                  State     Until
2026-12-18 11:20  npm-main   next      16.5.2   cooldown-active       open      [ Withdraw ]
                  "needed for the release of 2026-12-19"
2026-12-16 09:05  pypi-html  requests  2.34.2   publish-time-missing  approved  2026-12-31 00:00
                  "release build pins this version"                   by alice
2026-12-10 14:30  npm-main   undici    8.14.1   cooldown-active       rejected
                  "hotfix for the upload page"                        by alice
                   rejected: "wait for the cooldown, no security fix in this version"
```

## User web UI: ask for an exemption

`Ask for one...` opens the form empty. From `blocked-page` it opens with mirror, package, and version filled in.

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

Exemptions > Ask

Mirror     [npm-main     v]
Package    [next_______________]
Version    [16.5.2_____]
Block      cooldown-active   too new, age 2 d 16 h, cooldown 3 d    ends 2026-12-18 18:55 UTC
Reason     [needed for the release of 2026-12-19__________________________________]

[ Ask ]   [ Cancel ]
```

## User web UI: empty

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

Exemptions

My requests   0                                                               [ Ask for one... ]
```

## Admin web UI: requests and exemptions

Open requests come first. `pypi-html` `urllib3` 2.8.1 is an `[[exemptions]]` entry in the config file.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Exemptions

Open requests   2
Asked              By      Mirror      Package    Version  Code
2026-12-18 11:20   carol   npm-main    next       16.5.2   cooldown-active          [ Decide... ]
                   "needed for the release of 2026-12-19"
2026-12-18 10:02   alice   npm-main    vite       8.4.5    cooldown-active            own request
                   "dev server fix for the build on Windows"

In force   2
Mirror     Package   Version  Owner  Expires                          From
pypi-html  requests  2.34.2   erin   2026-12-31 00:00 UTC             web UI  [ Shorten ] [ Revoke ]
pypi-html  urllib3   2.8.1    alice  2026-12-19 00:00 UTC  12 h left  file mirror.toml

Closed, last 30 days   4                                                               [ Show ]
```

## Admin web UI: decide

`Decide...` opens the request. The expiry is filled in with the end of the cooldown.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Exemptions > npm-main next 16.5.2

Asked by     carol   2026-12-18 11:20 UTC
Reason       "needed for the release of 2026-12-19"
Block        cooldown-active   too new, age 2 d 16 h, cooldown 3 d
Published    2026-12-15 18:55 UTC
Cooldown     3 days   ends 2026-12-18 18:55 UTC
Feed         not listed   read 2026-12-18 11:00 UTC
Files        1   hashes on package-detail

Expires      [2026-12-18 18:55] UTC                                                     [ Approve ]
Reject       [__________________________________________________________]                [ Reject ]
```

A request for a version without a publish time (`publish-time-missing`) has no cooldown end, so `Expires` starts
empty and must be filled in. The expiry is at most `policy.exemption_max_lifetime` (30 days by default) ahead, and
for a version in its cooldown not after the end of the cooldown.

## Admin web UI: own request

The default: the user who asked cannot approve.

```text
Asked by     alice   2026-12-18 10:02 UTC
Expires      approval by another security admin or admin
Reject       [__________________________________________________________]                [ Reject ]
```

With `policy.approve_own_request` on:

```text
Asked by     alice   2026-12-18 10:02 UTC
Expires      [2026-12-18 21:40] UTC   alert own-approval                                [ Approve ]
```

## Admin web UI: add an exemption

A security admin or an admin grants an exemption without a request. Nobody else has looked at it, so the grant is an
own approval of the user who makes it, whoever the owner is. `Add exemption...` shows next to `Open requests` only
while `policy.approve_own_request` is on; each grant raises the alert `own-approval`, and the audit log entry marks it
as an own approval. The owner is the person who answers for the exemption.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Exemptions > Add

Mirror     [npm-main     v]
Package    [next_______________]
Version    [16.5.2_____]
Owner      [carol         v]
Reason     [needed for the release of 2026-12-19__________________________________]
Expires    [2026-12-18 18:55] UTC
Alert      own-approval

[ Add ]   [ Cancel ]
```

## Errors

```text
! not exemptable: deny-list; an exemption lifts cooldown-active and publish-time-missing only
! not exemptable: served now (ok)
! version not seen: pull it once, the pull is blocked and records the version, then ask again
! version: one exact version; "2.32.*" is a range
! version: one exact version; "latest" is a tag
! expires: required, after 2026-12-18 12:00 UTC
! expires: earlier than 2026-12-31 00:00 UTC only
! expires: longer than policy.exemption_max_lifetime allows; choose an earlier expiry
! expires: after the end of the cooldown of the version, 2026-12-18 18:55 UTC
! not approved: the request was decided by bob at 11:58 UTC
! not approved: own request
! not changed: entry in mirror.toml line 41
```

| Line | When |
|---|---|
| `not exemptable` | the version is served, or blocked with a code that an exemption does not lift: `private-namespace`, `deny-list`, `malware`, `feed-unavailable`, `hash-missing`, `hash-mismatch`, `install-script`, `external-source`, `policy-unavailable` |
| `version not seen` | mirror holds no publish time, hash record, or sight of the version |
| `version` | the input names a range, a pattern, or a tag, or a version the package type cannot read |
| `expires` | the expiry is missing or in the past; it is more than `policy.exemption_max_lifetime` ahead, or after the end of the cooldown of a version in its cooldown; on `Shorten`, it is not earlier than the current expiry |
| `not approved` | another user decided first, or the requester approves while `policy.approve_own_request` is off |
| `not changed` | the exemption is an entry of the config file; it changes in the file only |

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| My requests (user web UI) | one's own requests, newest first: time, mirror, package, version, the code of the block when asked, state, expiry of the exemption, the reason, and who decided | the requests of the user | `listMyExemptionRequests` |
| State | `open`, `approved`, `rejected`, `withdrawn`, or `closed` (the block ended without a decision) | the request | |
| `Withdraw` | on an open request of one's own | | `withdrawMyExemptionRequest`; writes the audit log |
| `Ask for one...`, `Ask` | the form: mirror, package, version, reason, and the current block | the decision for the version | `createMyExemptionRequest`, scope `exemptions.request`; writes the audit log. Lets nothing through: the version stays blocked |
| Open requests (admin web UI) | every open request, oldest first, with the reason the requester wrote | the requests | `listExemptionRequests` |
| `Decide...` | the request, the block, publish time, cooldown, feed result, and a link to `package-detail` for the files and hashes | the request, the stored metadata, the feed | opens the decision |
| `Approve` | with the expiry, filled in with the end of the cooldown | | `approveExemptionRequest`, scope `exemptions.approve`; writes the audit log. The exemption covers the exact version on the one mirror, and its owner is the requester. An own approval with `policy.approve_own_request` raises the alert `own-approval` |
| `Reject` | with a reason, required | | `rejectExemptionRequest`, scope `exemptions.approve`; writes the audit log |
| own request | in place of `Approve` while `policy.approve_own_request` is off | the request and the user | |
| In force | active exemptions: mirror, package, version, owner, expiry, time left below 24 hours, and whether the entry is from the web UI or the config file (file name) | `[[exemptions]]` from the database and the file | `listExemptions` |
| `Shorten` | a new expiry, earlier than the current one | | `shortenExemption`; writes the audit log |
| `Revoke` | a confirmation | | `revokeExemption`; writes the audit log. From the next request the version is decided as if the exemption did not exist |
| `Add exemption...`, `Add` | the form: mirror, package, version, owner, reason, expiry, all required; only while `policy.approve_own_request` is on | | `createExemption`, scope `exemptions.approve`; an own approval: raises the alert `own-approval` and writes the audit log as an own approval |
| Closed | requests decided, withdrawn, or closed, and exemptions that expired or were revoked, in the last 30 days | the requests and the audit log | `Show` lists them |

- An exemption lifts the publish time check and the cooldown for one exact version on one mirror and nothing else
  ([entries and exemptions](../concepts/04-policy-model.md#entries-and-exemptions)).
- A user web UI page never shows `Approve`, `Reject`, `Shorten`, `Revoke`, or `Add exemption`: those routes exist on
  the admin port only ([decision 0015](../decisions/0015-three-ports.md)).
- A request made with a machine token counts as a request of that token, `token:<id>`, within its scopes; the
  account that created it lends it no rights ([tokens](../concepts/05-roles-and-auth.md#tokens)).

## Text keys

| Key | English |
|---|---|
| `exemptions.title` | Exemptions |
| `exemptions.mine` | My requests <count> |
| `exemptions.ask` | Ask for one... |
| `exemptions.asked` | Asked |
| `exemptions.mirror` | Mirror |
| `exemptions.package` | Package |
| `exemptions.version` | Version |
| `exemptions.code` | Code |
| `exemptions.state` | State |
| `exemptions.withdraw` | Withdraw |
| `exemptions.by` | by <name> |
| `exemptions.rejected` | rejected: "<reason>" |
| `exemptions.ask-title` | Ask |
| `exemptions.reason` | Reason |
| `exemptions.ask-submit` | Ask |
| `exemptions.not-asked` | not asked: <reason> |
| `exemptions.not-withdrawn` | not withdrawn: <reason> |
| `exemptions.open` | Open requests <count> |
| `exemptions.add` | Add exemption... |
| `exemptions.requester` | By |
| `exemptions.own-request` | own request |
| `exemptions.decide` | Decide... |
| `exemptions.in-force` | In force <count> |
| `exemptions.owner` | Owner |
| `exemptions.expires` | Expires |
| `exemptions.source` | From |
| `exemptions.left` | <age> left |
| `exemptions.from-file` | config file |
| `exemptions.from-web` | web UI |
| `exemptions.shorten` | Shorten |
| `exemptions.revoke` | Revoke |
| `exemptions.closed` | Closed, last 30 days <count> |
| `exemptions.show` | Show |
| `exemptions.asked-by` | Asked by |
| `exemptions.block` | Block |
| `exemptions.alert-own` | alert own-approval |
| `exemptions.approve` | Approve |
| `exemptions.needs-other` | approval by another security admin or admin |
| `exemptions.reject` | Reject |
| `exemptions.new-expiry` | New expiry |
| `exemptions.revoke-confirm` | decided without the exemption from the next request |
| `exemptions.add-title` | Add |
| `exemptions.alert` | Alert |
| `exemptions.add-submit` | Add |
| `exemptions.not-approved` | not approved: <reason> |
| `exemptions.not-rejected` | not rejected: <reason> |
| `exemptions.not-added` | not added: <reason> |
| `exemptions.not-changed` | not changed: <reason> |
| `exemptions.not-revoked` | not revoked: <reason> |
