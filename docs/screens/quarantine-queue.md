# Quarantine queue

Lists the files that mirror blocked for a security reason and keeps for analysis, and lets a security admin download
or delete one.

| Property | Value |
|---|---|
| Web UI | admin web UI, admin port 4477 ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | security admin and admin (scopes `quarantine.read`, `quarantine.write`, `packages.release`); no other role, and no page on the user web UI |
| Flow | [5. Incident response](../concepts/02-user-flows.md#5-incident-response) |
| Width | 100 columns at most |
| Rules | quarantine: [storage and cache](../concepts/09-storage-and-cache.md#fixed-rules), rule 8; releases: [policy model](../concepts/04-policy-model.md#entries-and-exemptions) |

The frame around the page is the [layout](README.md#layout) of the web UIs.
A `!` marks something that is wrong.

## Normal

The current time in every state is 2026-12-18 12:00 UTC. The feed entry for `chalk` 5.6.1 is `MAL-2025-46969`
([policy model, examples](../concepts/04-policy-model.md#examples)).

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Quarantine

Mirror [all       v]   Code [all            v]   Package [____________]   [ Filter ]

3 files   1.9 MB

Quarantined        Mirror     Package          Version  File                     Code
2026-12-18 11:02   npm-main   chalk            5.6.1    chalk-5.6.1.tgz          malware
2026-12-17 08:40   go-main    golang.org/x/net v0.47.0  v0.47.0.zip              blob-damaged
2026-12-02 16:15   npm-main   debug            4.4.2    debug-4.4.2.tgz          malware
```

## Details of one file

The package name opens one file. A release is listed when `policy.allow_malware_release` is on and a release names this
version on this mirror.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Quarantine > chalk 5.6.1

Mirror        npm-main  (npm)
Package       chalk 5.6.1
File          chalk-5.6.1.tgz
Code          malware
Feed entry    MAL-2025-46969
sha256        3f1e7a...c09b
Size          41.2 kB
Quarantined   2026-12-18 11:02 UTC
This node     copy present

Release       none

[ Download ]   [ Delete... ]   [ Release version... ]   Audit log: this version
```

## Release form

`Release version...` exists only while `policy.allow_malware_release` is on. Without it the button is not on the
page.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Quarantine > chalk 5.6.1 > Release

Release    npm-main   chalk 5.6.1
Owner      [alice           v]
Reason     [false report, confirmed by the feed_______________________________]
Expires    [2026-12-20 00:00] UTC
Alert      malware-release
File       new copy from the upstream; quarantined copy stays

[ Release ]   [ Cancel ]
```

## A release about to expire

```text
Release       until 2026-12-18 18:00 UTC   6 hours left
              owner alice   reason "false report, confirmed by the feed"
              file mirror.toml
```

The release comes from the config file, so the page has no `Remove` and no change of the expiry for it. A release
made in the admin web UI shows `[ Remove release ]` in place of the file name.

## Delete

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Quarantine > chalk 5.6.1 > Delete

Delete chalk-5.6.1.tgz   sha256 3f1e7a...c09b   41.2 kB
Confirm version   [5.6.1___]

[ Delete ]   [ Cancel ]
```

## Empty

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Quarantine

Mirror [all       v]   Code [all            v]   Package [____________]   [ Filter ]

0 files
```

## Errors

```text
! not deleted: audit-unavailable
! download: no copy on this node
! release refused: release in force until 2026-12-20 00:00 UTC
! release refused: expires 2026-12-17 00:00 UTC is in the past
```

| Line | When |
|---|---|
| `not deleted` | the audit log entry of the delete cannot be written; nothing changed |
| `download` | the node that answers holds no copy; another node of the cluster may hold one |
| `release refused` | a release for the version on the mirror is in force, or the expiry is missing or in the past |

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Filters | mirror, code, package name | the request | `listQuarantinedFiles` with the filters; changes nothing |
| Count and size | files and bytes in quarantine on this node | the quarantine marks and the files under `quarantine/` | |
| Row | time, mirror, package, version, file name, code | the quarantine mark (agreed state) | the package name opens the details of the file |
| Code | `malware` for a version the feed reports; `blob-damaged` for a stored file whose bytes no longer match its name | the quarantine mark | |
| Feed entry | the ids of the feed entries | the feed entries of the version | |
| sha256, size | the hash of the bytes found and their size | the file under `quarantine/` | |
| This node | whether this node holds a copy | the node state | |
| Release | the release in force for this version on this mirror: expiry, time left, owner, reason, and the config file if the entry is in it | `[[malware_releases]]` | |
| `Download` | the file as `application/octet-stream`, named by its sha256 | the file under `quarantine/` | `getQuarantinedFileContent`, scope `quarantine.read`; the download is written to the audit log with the user and the client address |
| `Delete...` | a confirmation that asks for the version | | `deleteQuarantinedFile`, scope `quarantine.write`; writes the audit log; the file and its quarantine mark are removed, the hash record stays |
| `Release version...` | the release form; only while `policy.allow_malware_release` is on | the policy | `createMalwareRelease`, scope `packages.release`; writes the audit log and raises the alert `malware-release`. Owner, reason, and expiry are required, the expiry is in the future |
| `Remove release` | for a release made in the admin web UI | | `deleteMalwareRelease`, scope `packages.release`; writes the audit log. From the next request the version is blocked as `malware` again |
| Audit log: this version | a link | | opens `audit-log` filtered by mirror, package, and version |

- No route on the repository port or the user port reads from `quarantine/`. A release never moves a file out of
  quarantine; mirror fetches the file again, and it must match the hash record
  ([quarantine and a released version](../concepts/09-storage-and-cache.md#quarantine-and-a-released-version)).
- The download sends the bytes as they are. The page never opens or shows the content of a file.
- The scrub also reads files under `quarantine/` and compares their hash with their name
  ([scrub](../concepts/09-storage-and-cache.md#scrub)).

## Open decisions

| Decision | Options | Recommendation |
|---|---|---|
| Code of a damaged blob in quarantine | a. `hash-mismatch`, the code of a file whose upstream content changed; b. a code of its own, `blob-damaged`, named like the alert | b: the upstream did nothing wrong, and the fetch again can repair the file. The code is then added to the errors of [the policy model](../concepts/04-policy-model.md#errors-that-are-not-decisions). The mockup shows b |
| Where the release form lives | a. here, on a quarantined file; b. on `package-detail` only, which also covers a reported version that was never cached; c. both, one form | c: the form needs mirror, package, and version, which both pages have |
