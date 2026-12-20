# package-detail

One package on one mirror: every version with its publish time, its decision, the reason code, and until when a block
holds; the files and hashes of a version; and the actions that block, release, pin, or ask. Planned design.

| | |
|---|---|
| Web UI | user web UI, user port 5477, read only; admin web UI, admin port 4477 |
| Role | reader and higher (`packages.read`). User web UI: `Ask for exemption` for a developer and higher (`exemptions.request`). Admin web UI: `Block` (`packages.block`), `Edit cooldown` (`policy.write`), and `Release` (`packages.release`) for a security admin and an admin; `Pin` for an admin (`cache.write`) |
| Flow | [4. A version is blocked](../concepts/02-user-flows.md#4-a-version-is-blocked), steps 3 and 5; [5. Incident response](../concepts/02-user-flows.md#5-incident-response), steps 1 to 3 |
| Path | `/mirrors/<name>/packages/<package>`; a `/` in the package name is `%2F` |
| Width | web screen, 100 columns at most |

The example time is 2026-12-18 12:00 UTC, as in the examples of
[the policy model](../concepts/04-policy-model.md#examples).

## Normal, admin web UI

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

  Mirrors > npm-main > next                                                [ Block ]  [ Pin ]

  Type            npm                          metadata fetched 11:58 UTC
  Cooldown        3 days                       global                       [ Edit cooldown ]
  Requests        1 open                                                        Exemptions >
  Versions        [x] hide prereleases

  Version    Published              Age         Decision   Code              Until
  16.5.3     2026-12-17 05:48 UTC   1 d 6 h     blocked    cooldown-active   2026-12-20 05:48 UTC
                                                too new, age 1 day, cooldown 3 days
  16.5.2     2026-12-15 18:55 UTC   2 d 17 h    blocked    cooldown-active   2026-12-18 18:55 UTC
                                                too new, age 2 days, cooldown 3 days
  16.5.1     2026-12-07 13:04 UTC   10 d 22 h   served     ok
  16.5.0     2026-12-02 16:09 UTC   15 d 19 h   served     ok
  16.4.6     2026-11-09 20:33 UTC   38 d 15 h   served     ok
  16.4.5     2026-11-03 18:01 UTC   44 d 17 h   served     ok

                                                                                    [ 20 more ]
```

## A blocked version, user web UI

The developer opens 16.5.2. A row opens below itself.

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

  Mirrors > npm-main > next > 16.5.2

  Decision        blocked   cooldown-active   until 2026-12-18 18:55:01 UTC
                  too new, age 2 days, cooldown 3 days
  Published       2026-12-15 18:55:01 UTC
  Feed            not listed                   read 11:00 UTC
  Install script  no
  Exemption       none

  File                Size      Cached   Hash
  next-16.5.2.tgz     45.6 MB   no       sha512-FyzA37Qy2PyYXfu8otcZVJc/qnKlzfr...   upstream
                                         none                                       record

                                                                       [ Ask for exemption ]
```

## A served version, admin web UI

```text
  Mirrors > npm-main > next > 16.5.1                                                 [ Pin ]

  Decision        served    ok
  Published       2026-12-07 13:04:29 UTC
  Feed            not listed                   read 11:00 UTC
  Install script  no

  File                Size      Cached   Hash
  next-16.5.1.tgz     45.5 MB   yes      sha512-xGxfPz9+YECp/Cc9ayKaIYvAJ9QvsHI...   upstream
                                         sha256 35c0fe8dd2536f7347d4b1c75a963db5...   record
  Last served     2026-12-18 11:52 UTC
```

## Blocked by a check that no exemption lifts

```text
  Mirrors > npm-main > chalk                                               [ Block ]  [ Pin ]

  Type            npm                          metadata fetched 11:41 UTC
  Cooldown        3 days                       global                       [ Edit cooldown ]

  Version    Published              Age         Decision   Code              Until
  6.0.1      2026-09-27 03:40 UTC   82 d 8 h    served     ok
  6.0.0      2026-07-26 14:51 UTC   144 d 21 h  served     ok
  5.6.2      2025-09-08 14:47 UTC   465 d 21 h  served     ok
! 5.6.1      2025-09-08 13:13 UTC   465 d 22 h  blocked    malware
                                                reported as malware: MAL-2025-46969
                                                removed upstream; file in quarantine  Quarantine >
  5.6.0      2025-08-17 07:27 UTC   488 d 4 h   served     ok
```

With `policy.allow_malware_release = true`, a security admin sees `[ Release ]` on the row of 5.6.1. Without it, no
control is on the row. On the user web UI the row is the same, without the link to the quarantine.

## Served by an exemption

```text
  Version    Published              Age         Decision   Code              Until
  16.5.3     2026-12-17 05:48 UTC   1 d 6 h     blocked    cooldown-active   2026-12-20 05:48 UTC
                                                too new, age 1 day, cooldown 3 days
  16.5.2     2026-12-15 18:55 UTC   2 d 17 h    served     exemption         2026-12-18 18:55 UTC
                                                owner carol: needed for the release of 2026-12-19
```

## From the config file

```text
  Mirrors > npm-main > left-pad                                            [ Block ]  [ Pin ]

  Type            npm                          metadata fetched 10:02 UTC
  Cooldown        14 days                      left-pad                          mirror.toml

  Version    Published              Age         Decision   Code              Until
  1.3.0      2018-04-09 01:10 UTC   3175 d 10 h served     ok
  1.2.0      2017-11-17 05:48 UTC   3318 d 6 h  served     ok
  1.1.3      2016-10-01 08:01 UTC   3730 d 3 h  served     ok
```

The file sets the cooldown of the package (`[mirrors.npm-main.packages."left-pad".policy]`), so `Edit cooldown` is off.
A deny entry, an allow entry, or an exemption from the file shows the file name on its row and has no `Remove`.

## Block

```text
  Mirrors > npm-main > next > Block

  Versions        (*) chosen   [x] 16.5.3   [ ] 16.5.2   [ ] 16.5.1   [ ] 16.5.0   more >
                  ( ) whole package
  Level           (*) mirror npm-main
                  ( ) package type npm: every npm mirror
  Reason          [_____________________________________________]

                                                                       [ Cancel ]  [ Block ]
```

## Block a package mirror has not seen

```text
  Mirrors > npm-main > plain-crypto-js

  plain-crypto-js   not requested on npm-main

  Versions        (*) version  [4.2.1________]
                  ( ) whole package
  Level           (*) mirror npm-main
                  ( ) package type npm: every npm mirror
  Reason          [_____________________________________________]

                                                                       [ Cancel ]  [ Block ]
```

On the user web UI this page shows `plain-crypto-js   not requested on npm-main` alone.

## Private namespace

```text
  Mirrors > npm-main > @example-corp/billing-client

  Decision        blocked   private-namespace
                  private namespace: @example-corp/*
  Upstream        not asked
```

## Errors

```text
  Mirrors > npm-main > next                                                [ Block ]  [ Pin ]

! Metadata        upstream-unavailable since 11:48 UTC         stored copy from 11:30 UTC
                  version lists fail; cached files of a known version are served
  Cooldown        3 days                       global                       [ Edit cooldown ]

  Version    Published              Age         Decision   Code              Until
  16.5.3     2026-12-17 05:48 UTC   1 d 6 h     blocked    cooldown-active   2026-12-20 05:48 UTC
                                                too new, age 1 day, cooldown 3 days
  16.5.2     2026-12-15 18:55 UTC   2 d 17 h    blocked    cooldown-active   2026-12-18 18:55 UTC
                                                too new, age 2 days, cooldown 3 days
  16.5.1     2026-12-07 13:04 UTC   10 d 22 h   served     ok
```

```text
  Mirrors > pypi-html > requests

! Metadata        upstream-unavailable; no stored copy
```

```text
  Mirrors > npm-main > next > Block

  Reason          [_____________________________________________]
! Reason          required
```

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Type, metadata fetched | the package type and the time of the stored metadata | the store | none; the page asks no upstream |
| Cooldown | the effective cooldown for this package and its level: `default`, `global`, the type, the mirror, the package, and the file name when the file sets it | `policy.cooldown` by [inheritance](../concepts/04-policy-model.md#inheritance) | `Edit cooldown` sets `mirrors.<name>.packages."<package>".policy.cooldown`; a shorter value needs `policy.reason`; audit log |
| Requests | open exemption requests for this package on this mirror | the store | link to `exemptions` |
| Hide prereleases | on by default; the package type says what a prerelease is | the version rules of the type | filters the table; changes nothing stored |
| Version table | every version of the stored metadata, newest first, 20 per page, and each version for which mirror holds a hash record or a quarantined file, marked `removed upstream` | stored metadata, hash records | a version is a link to its detail |
| Published, Age | the publish time and the age in days and hours | the upstream metadata; the clock of the node | |
| Decision, Code | `served` or `blocked` (`status.serve`, `status.block`) and the reason code, then the short text of the code on the next line | the policy for the current time ([order of checks](../concepts/04-policy-model.md#order-of-checks), [reason codes](../concepts/04-policy-model.md#reason-codes)) | |
| Until | when a block ends by itself (`cooldown-active`), or when an exemption or a release ends | the publish time and the cooldown; the expiry of the exemption or release | |
| `!` on a row | `malware`, `hash-mismatch`, `hash-missing`, `feed-unavailable`, `policy-unavailable`; `danger` | the reason code | |
| Install script | npm: `no`, `flagged`, or `blocked` with the flag that set it | the npm metadata, `policy.install_scripts` | |
| Feed | `not listed` or the entry id, and the time of the last feed read | the feed | |
| Exemption | none, a request and its state, or the exemption with owner and end | `[[exemptions]]`, the requests | |
| File, Size, Cached | each file of the version, its size, whether a blob is stored | the upstream metadata, the store | |
| Hash | the hash the upstream states, and the hash record; the full value is in the title and can be copied | the upstream metadata, the hash record | |
| Last served | the last serve of the blob on this node | node state | |
| Ask for exemption | user web UI, developer and higher; only for `cooldown-active` and `publish-time-missing` | the reason code | opens the request form of `exemptions` for this version; the version stays blocked |
| Block | admin web UI | | opens the block form |
| Block form | chosen versions or the whole package; the level: this mirror or the package type; a reason | | one operation that adds one deny entry per version (`policy.deny`), scope `packages.block` at either level, and writes the audit log; in force from the next request |
| Release | admin web UI, a `malware` row, only with `policy.allow_malware_release` | the setting, `packages.release` | opens the one release form, the same as on [quarantine-queue](quarantine-queue.md#release-form): owner, reason, and expiry; adds a `[[malware_releases]]` entry; raises an alert |
| Pin | admin web UI, for the package or one version | `[[pins]]` | adds or removes a pin; a pin fetches nothing ([eviction](../concepts/09-storage-and-cache.md#eviction)) |
| Quarantine | a link to `quarantine-queue` | | |

| State | What the screen shows |
|---|---|
| Normal | the versions with their decisions |
| Empty | a package that this mirror has not stored: the user web UI says so; the admin web UI offers the block form with a version typed by hand ([flow 5](../concepts/02-user-flows.md#5-incident-response)) |
| A blocked version | the reason code and its short text, and when the block ends; `Ask for exemption` only where an exemption can lift the block |
| From the config file | the file name after a value or an entry the file sets; no control for it |
| Error | `!` on the metadata line when the upstream does not answer; the stored copy and its decisions stay, or `no stored copy` |
| Private namespace | the block and `not asked`; no version table, because mirror never asks the upstream for the name |

A block from `hash-mismatch` shows the upstream hash and the hash record on the version detail; the page has no
control that changes a hash record ([policy model](../concepts/04-policy-model.md#order-of-checks)).

## Text keys

| Key | English |
|---|---|
| `package-detail.block` | Block |
| `package-detail.pin` | Pin |
| `package-detail.unpin` | Unpin |
| `package-detail.type` | Type |
| `package-detail.metadata-fetched` | metadata fetched <time> |
| `package-detail.cooldown` | Cooldown |
| `package-detail.edit-cooldown` | Edit cooldown |
| `package-detail.requests` | Requests |
| `package-detail.requests-open` | <count> open |
| `package-detail.versions` | Versions |
| `package-detail.hide-prereleases` | hide prereleases |
| `package-detail.version` | Version |
| `package-detail.published` | Published |
| `package-detail.age` | Age |
| `package-detail.decision` | Decision |
| `package-detail.code` | Code |
| `package-detail.until` | Until |
| `package-detail.removed-upstream` | removed upstream; file in quarantine |
| `package-detail.feed` | Feed |
| `package-detail.feed-not-listed` | not listed |
| `package-detail.feed-read` | read <time> |
| `package-detail.install-script` | Install script |
| `package-detail.install-script-no` | no |
| `package-detail.install-script-flagged` | flagged |
| `package-detail.exemption` | Exemption |
| `package-detail.exemption-owner` | owner <owner>: <reason> |
| `package-detail.file` | File |
| `package-detail.size` | Size |
| `package-detail.cached` | Cached |
| `package-detail.hash` | Hash |
| `package-detail.hash-upstream` | upstream |
| `package-detail.hash-record` | record |
| `package-detail.last-served` | Last served |
| `package-detail.ask-exemption` | Ask for exemption |
| `package-detail.release` | Release |
| `package-detail.quarantine` | Quarantine |
| `package-detail.block-versions` | Versions |
| `package-detail.block-chosen` | chosen |
| `package-detail.block-version` | version |
| `package-detail.block-whole` | whole package |
| `package-detail.block-level` | Level |
| `package-detail.block-level-mirror` | mirror <name> |
| `package-detail.block-level-type` | package type <type>: every <type> mirror |
| `package-detail.reason` | Reason |
| `package-detail.reason-required` | required |
| `package-detail.not-requested` | not requested on <mirror> |
| `package-detail.upstream` | Upstream |
| `package-detail.not-asked` | not asked |
| `package-detail.metadata` | Metadata |
| `package-detail.down-stored` | upstream-unavailable since <time>   stored copy from <time> |
| `package-detail.down-effect` | version lists fail; cached files of a known version are served |
| `package-detail.no-stored-copy` | upstream-unavailable; no stored copy |
| `common.more` | <count> more |

The short texts of the codes are the `reason.` keys of the [README](README.md#text-keys).
