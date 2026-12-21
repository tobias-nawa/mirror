# Security defaults

Shows every security setting with its value and where the value comes from, and lists each strict default that is
opened, with its own reason and owner.

| Property | Value |
|---|---|
| Web UI | admin web UI, admin port 4477 ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | security admin and admin see the page. Changes: `policy.write` (security admin, admin) for `[policy]` and `[feed]`; `auth.write` and `update.check` for an admin only. A row the user may not change has no `Change` |
| Flow | [1. First start and setup](../concepts/02-user-flows.md#1-first-start-and-setup), step 7 and later changes |
| Width | 100 columns at most |
| Rules | [security defaults](../concepts/03-security-defaults.md#defaults), [which value wins](../concepts/07-configuration.md#which-value-wins), [settings that open a strict default](../use/config-reference.md#settings-that-open-a-strict-default) |

The frame around the page is the [layout](README.md#layout) of the web UIs.
A `!` marks something that is wrong.

Where a value comes from, as [configuration](../concepts/07-configuration.md#which-value-wins) defines it:

| Mark on the row | Source | Change in the web UI |
|---|---|---|
| `default` | built-in default | yes |
| none | the database, saved in the web UI or the admin API | yes |
| `file mirror.toml:14` | the config file, with the line | no: the row has no `Change` |

## Normal

The file `mirror.toml` sets the global cooldown to 3 days. An admin turned on pulls without a token for the mirror
`npm-docs` and named an internal upstream for `npm-internal`.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Security defaults

Opened   3
  Pulls without a token      npm-docs       2026-12-01 10:12 UTC   bob  [ Mirror ]
                             "public docs build on the lab network"
  Upstream on private host   npm-internal   2026-11-20 08:30 UTC   bob  [ Mirror ]
                             "our own registry, npm.example.org"
  Private namespace served   npm-internal   2026-11-20 08:31 UTC   bob  [ Mirror ]
                             "@example-corp/* from the internal registry"
  Plain HTTP upstream        off
  OIDC on private host       off
  External sources           off
  Malware release            off                                                       [ Change ]
  Dry run without an end     off
  Own approval               off                                                       [ Change ]

Policy
  Cooldown                   3 days      file mirror.toml:14
  Dry run                    off         default                                       [ Change ]
  Install scripts (npm)      flag        default                                       [ Change ]
  Maximum feed age           24 hours    default                                       [ Change ]
  Stale metadata if down     off         default

Login and tokens
  Local accounts             on          default
  Token expiry               90 days     default
  Token expiry, longest      365 days    default
  Rotated token works        24 hours    default
  Session                    12 hours    default
  Idle timeout               30 minutes  default
  Password, shortest         15 chars    default
  Update check               on          default

Ports                                    file mirror.toml, restart or reload
  Repository   6477   192.0.2.10   TLS mirror-ca
  User         5477   192.0.2.10   TLS mirror-ca
  Admin        4477   127.0.0.1    TLS mirror-ca
  Metrics      off
  Cluster      closed

Fixed   login required, hash check before every serve, changed hash blocks, no publish time
        blocks, malware blocks, HTTPS to public upstreams, settings on the admin port only,
        database encrypted, audit log append only
```

`Stale metadata if down` is a cache setting; it is changed on `storage`. An admin sees `[ Change ]` on every row of
"Login and tokens".

## Change a value

`Change` opens the row. A value that relaxes the policy needs a reason.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Security defaults > Dry run

Dry run          (x) on   ( ) off
Level            global
Until            [2026-12-31 00:00] UTC    [ ] never
Reason           [see what the new cooldown would block before builds fail__________]
Serves           versions that cooldown-active or publish-time-missing would block

[ Save ]   [ Cancel ]
```

## Open a strict default

The settings of [settings that open a strict default](../use/config-reference.md#settings-that-open-a-strict-default)
([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)). Each form names what follows when the
setting is on, and asks for the reason and the owner of this one setting.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Security defaults > Own approval

Own approval     (x) on   ( ) off          policy.approve_own_request
Who              security admin, admin
Alert            own-approval, per approval
Reason           [one security admin in this team___________________________________]
Owner            [alice                v]

[ Save ]   [ Cancel ]
```

## Fixed by the config file

`database.ignore_settings = true` makes the file the whole truth. No row has `Change`.

```text
mirror admin                                                               alice  security-admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Security
----------------------------------------------------------------------------------------------------

Security defaults

Read only   database.ignore_settings   file mirror.toml:9

Opened   0
Policy
  Cooldown                   3 days      file mirror.toml:14
  Dry run                    off         default
  ...
```

## Nothing opened

The state after the first start: every strict default is in force.

```text
Opened   0
```

## Errors

```text
! not saved: policy.cooldown is set in mirror.toml line 14
! not saved: reason required for a shorter cooldown
! not saved: own approval needs its reason and owner
! not saved: dry run needs an end time or "never"
! not saved: value changed by bob at 11:58 UTC; reload the page
! not saved: audit-unavailable
```

| Line | When |
|---|---|
| `set in mirror.toml` | the file sets the key; the admin API answers the same with `set-in-file` |
| `reason required` | a shorter cooldown or a dry run is saved without a reason |
| `needs its reason and owner` | a setting that opens a strict default is saved without its own reason or owner |
| `dry run needs an end` | `policy.dry_run` on without `policy.dry_run_until` |
| `changed by` | another user saved the key after the page was opened |
| `audit-unavailable` | the audit log entry cannot be written; nothing changed |

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Opened | the settings of [settings that open a strict default](../use/config-reference.md#settings-that-open-a-strict-default), `off` or each place where one is on: mirror or level, time, owner, and reason | the effective settings; the reason and the owner from `<key>_reason` and `<key>_owner` of that key at that place, also for a value from the file; the time from the audit log entry of the change | `[ Mirror ]` opens `mirror-detail`, where per-mirror keys change |
| External sources | the mirrors that serve a version whose metadata names a dependency fetched outside mirror, which is blocked by default with `external-source` | `mirrors.<name>.policy.external_sources` with `external_sources_reason` and `external_sources_owner` | changes on `mirror-detail` |
| Malware release | `policy.allow_malware_release` | the settings | `updateSettings`, scope `policy.write`, with reason and owner; writes the audit log |
| Own approval | `policy.approve_own_request` | the settings | `updateSettings`, scope `policy.write`, with reason and owner; writes the audit log |
| Policy rows | the global value of `policy.cooldown`, `policy.dry_run` with `policy.dry_run_until`, `policy.exemption_max_lifetime`, `policy.malware_release_max_lifetime`, `types.npm.policy.install_scripts`, `feed.max_age`, `cache.stale_if_down`, and the mark of their source | `listSettings`: value and source | `updateSettings`, scope `policy.write`; writes the audit log with old and new value and the reason |
| Login and tokens | the keys of `[auth]` and `update.check` | `listSettings` | `updateSettings`, admin only; writes the audit log |
| Ports | address, port, and TLS mode of each port; the metrics port; the cluster port | the start settings of this node | none: start settings live in the file only |
| Fixed | the rules without a key | [rules without a key](../use/config-reference.md#rules-without-a-key) | none |
| Read only | `database.ignore_settings` and its line | the config file | none |

- The policy of a package type, a mirror, or a package is on `mirror-detail` (issue
  [#20](https://github.com/tobias-nawa/mirror/issues/20)). This page shows the global level and every place where a
  strict default is opened.
- A value from the file shows its line, and the change goes into the file, then `mirror config reload`
  ([reload](../concepts/07-configuration.md#reload)).
- Opening a strict default writes the audit log, and the settings that raise an alert say so in their form.
- Each opened default has its own reason and owner, one pair per key and place; no two keys share a text
  ([configuration](../concepts/07-configuration.md#settings-that-open-a-strict-default)).
