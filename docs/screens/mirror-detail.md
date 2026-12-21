# mirror-detail

One mirror: its upstream, its effective policy with the level each value comes from, its entries, and the way to its
packages.

Built so far, at `/mirrors/<name>` on both web UIs:

- Admin web UI: type, path with the repository port and `Client setup >`, upstream, upstream state, pull token, and
  the policy rows with the level of each value and `config file` for a value of the file. Then the deny and allow
  entries with `Add` and `Remove` (a confirmation that names the entry and sends its ETag); the entries of the
  package type come first, without `Remove`.
- `Edit policy` shows for a security admin and an admin, `Edit` and `Remove` for an admin only, each on a mirror of
  the database while `database.ignore_settings` is off. `Edit policy` sends the cooldown, the dry run, and the
  install scripts as one `updateSettings` change (`policy.write`) with the ETag of the settings the form read; a
  stale ETag gets `412`, and a change that relaxes the policy needs the reason. `Edit` and `Remove` need
  `mirrors.write`; `Remove` asks for the name again before it calls the core.
- User web UI: the same head without the upstream address and the levels, and without controls.
- `Pull token` shows `not required` while `pull_without_token` is on, with `!` while the repository port also
  listens on an address that is not loopback.
- `Edit` at `/mirrors/<name>/edit` opens the fields of mirror-add with type and name fixed and changes the mirror
  with the ETag the form read; see [mirror-add](mirror-add.md).

Planned design: the cache line and `Storage >`, the private namespaces line and `Serve` on `Edit policy`, the
exemptions line, `Find`, the entry counts on `Remove`, and the deny and allow entries on the user web UI, which no
operation of the user side reads.

| | |
|---|---|
| Web UI | user web UI, user port 5477, read only; admin web UI, admin port 4477 |
| Role | reader and higher (`packages.read`). On the admin web UI, for a security admin and an admin: `Edit policy` and allow entries (`policy.write`), deny entries (`packages.block`); `Edit` and `Remove` for an admin (`mirrors.write`) |
| Flow | [2. Add an upstream as a mirror](../concepts/02-user-flows.md#2-add-an-upstream-as-a-mirror), step 7; [3. Connect a client](../concepts/02-user-flows.md#3-connect-a-client), step 1; [5. Incident response](../concepts/02-user-flows.md#5-incident-response) |
| Path | `/mirrors/<name>` |
| Width | web screen, 100 columns at most |

## Normal, admin web UI

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

  Mirrors > npm-main                                                      [ Edit ]  [ Remove ]

  Type            npm
  Path            /npm/npm-main/               repository port 6477          Client setup >
  Upstream        https://registry.npmjs.org/
  Upstream state  ok                           last fetch 11:58 UTC
  Pull token      required
  Cache           17.6 GB                      mode on                       Storage >

  Policy                                                                       [ Edit policy ]
  Cooldown        3 days                       global
  Dry run         off                          default
  Install scripts flag                         default

  Deny entries 3                                                                       [ Add ]
  Package         Version   Level       Reason
  event-stream    3.3.6     npm         GHSA-mh6f-8j2x-4483                     mirror.toml
  axios           1.14.1    npm-main    malicious dependency plain-crypto-js    [ Remove ]
  axios           0.30.4    npm-main    malicious dependency plain-crypto-js    [ Remove ]

  Allow entries 1                                                                      [ Add ]
  Package         Version   Level       Reason
  typescript      every     npm         built by our own pipeline               [ Remove ]

  Private namespaces   none served                                 npm: @example-corp/*

  Exemptions      1 in force, 1 request open                                    Exemptions >

  Package  [________________________]  [ Find ]
```

## Normal, user web UI

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

  Mirrors > npm-main

  Type            npm
  Path            /npm/npm-main/               repository port 6477          Client setup >
  Upstream state  ok                           last fetch 11:58 UTC
  Pull token      required

  Policy
  Cooldown        3 days
  Dry run         off
  Install scripts flag

  Deny entries 3
  Package         Version   Reason
  event-stream    3.3.6     GHSA-mh6f-8j2x-4483
  axios           1.14.1    malicious dependency plain-crypto-js
  axios           0.30.4    malicious dependency plain-crypto-js

  Allow entries 1
  Package         Version   Reason
  typescript      every     built by our own pipeline

  Package  [________________________]  [ Find ]
```

## Empty: a new mirror

```text
  Mirrors > go-main                                                       [ Edit ]  [ Remove ]

  Type            go
  Path            /go/go-main/                 repository port 6477          Client setup >
  Upstream        https://proxy.golang.org/
  Upstream state  no request yet
  Pull token      required
  Cache           0 B                          mode on                       Storage >

  Policy                                                                       [ Edit policy ]
  Cooldown        3 days                       global
  Dry run         off                          default

  Deny entries 0                                                                       [ Add ]
  Allow entries 0                                                                      [ Add ]
  Exemptions      0
```

## Edit policy

```text
  Mirrors > npm-internal > Policy

  Policy          Effective              This mirror
  Cooldown        3 days      global     [1__] [days v]
  Dry run         off         default    ( ) off  (*) until [2026-12-31 00:00] UTC  ( ) never
  Install scripts flag        default    [block v]
  Serve           @example-corp/*        [x] from this upstream
                  Reason  [our own packages come from the internal registry___]
                  Owner   [bob                     v]
  Reason          [_____________________________________________]
! Reason          required: cooldown 1 day is shorter than 3 days; dry run on

                                                                        [ Cancel ]  [ Save ]
```

## From the config file

The mirror `pypi-html` is a table of the config file. Its keys from the file are read only; the keys the file leaves
out can change here ([which value wins](../concepts/07-configuration.md#which-value-wins)).

```text
  Mirrors > pypi-html                                                                mirror.toml

  Type            pypi                                                               mirror.toml
  Path            /pypi/pypi-html/             repository port 6477          Client setup >
  Upstream        https://pypi.org/simple/                                           mirror.toml
! Upstream state  upstream-unavailable         since 11:48 UTC, 12 min
  Pull token      required                     default
  Cache           3.7 GB                       mode on                       Storage >

  Policy                                                                       [ Edit policy ]
  Cooldown        7 days                       pypi-html                         mirror.toml
  Dry run         off                          default
```

`Remove` is not offered for a mirror from the file, and `Edit` offers only the keys the file leaves out.

## Remove

```text
  Mirrors > npm-main > Remove

  Clients         /npm/npm-main/ answers not-found
  Entries         2 deny, 0 allow, 1 exemption, 2 pins: removed with the mirror
  Cache           blobs only npm-main uses: evicted at the next cleanup run
  Hash records    kept
  Audit log       kept

  Name again      [________________________]
                                                                      [ Cancel ]  [ Remove ]
```

## Error

```text
  Mirrors > npm-main

! Mirror unavailable   the database cannot be read; see the log of mirror
```

```text
  Mirrors > npm-ci

  npm-ci          no such mirror                                                     Mirrors >
```

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Type, Path | the package type and the path that clients use | `mirrors.<name>.type`, `repository.port` | `Client setup >` opens `client-setup` for this mirror |
| Upstream | the base address; admin web UI only | `mirrors.<name>.upstream` | |
| Upstream state | `ok` with the last fetch, `no request yet`, or `upstream-unavailable` with `!` and `danger` | the last fetch of this node | |
| Pull token | `required`, or `not required` with `!` while `pull_without_token` is on and the repository port listens on an address that is not loopback | `mirrors.<name>.pull_without_token`, `repository.addresses` | |
| Cache | size of the blobs this mirror uses, and the cache mode; admin web UI only | node state, `cache.mode` | `Storage >` opens `storage`, admin only |
| Policy | each setting of the mirror level, its effective value, and its level: `default`, `global`, the package type, the mirror, and the file name when the file sets it; `muted` for an inherited value | [inheritance](../concepts/04-policy-model.md#inheritance); `policy.cooldown`, `policy.dry_run`, `policy.dry_run_until`, `policy.install_scripts` (npm only) | `Edit policy`: security admin and admin; one operation, one audit log entry with the old and new values and the reason |
| Edit policy, Serve | the private namespaces of the package type, and whether this mirror serves one from its upstream | `types.<type>.private_namespaces`, `policy.serve_private_namespaces` | opens a strict default: its own reason and owner, both required (`serve_private_namespaces_reason`, `serve_private_namespaces_owner`) |
| Reason | one field for the policy of the mirror | `mirrors.<name>.policy.reason` | required when a value relaxes the policy: a shorter cooldown, dry run on |
| Deny entries, Allow entries | the entries of the package type and of this mirror: package, version or `every`, level, reason; an entry from the file names the file | `policy.deny`, `policy.allow` at both levels | `Add` and `Remove` for an entry of this mirror: deny entries with `packages.block`, as `Block` on `package-detail`; allow entries with `policy.write`. An entry of the package type changes on `security-defaults`; an entry from the file has no `Remove` |
| Private namespaces | the namespaces this mirror serves, and those of its package type | `policy.serve_private_namespaces`, `types.<type>.private_namespaces` | |
| Exemptions | counts of exemptions in force and open requests on this mirror | `[[exemptions]]`, the requests in the store | link to `exemptions`, filtered by this mirror |
| Package, Find | a field for a package name | | opens [package-detail](package-detail.md) of this mirror; asks no upstream |
| Edit | admin only | | opens the fields of [mirror-add](mirror-add.md) with type and name fixed; keys from the file are read only |
| Remove | admin only; not for a mirror from the file | | asks for the name again; one operation that removes the mirror with its settings, entries, exemptions, releases, and pins, and writes the audit log. Blobs that only this mirror uses are evicted at the next cleanup run; hash records and the audit log stay ([a removed mirror](../concepts/09-storage-and-cache.md#a-removed-mirror)) |

The user web UI shows the same page without the upstream address, the cache, the levels, and every control. It shows
no entry of another mirror.

| State | What the screen shows |
|---|---|
| Normal | the mirror, its policy, its entries |
| Empty | a new mirror: `no request yet`, no entries, no exemptions |
| Error | `! Mirror unavailable`; for an unknown name `no such mirror` and a link back |
| From the config file | the file name after each key the file sets; `Remove` not offered |
| Upstream down | `!` on the upstream state; the policy and the entries stay as they are |

## Text keys

| Key | English |
|---|---|
| `mirror-detail.type` | Type |
| `mirror-detail.path` | Path |
| `mirror-detail.path-port` | repository port <port> |
| `mirror-detail.client-setup` | Client setup |
| `mirror-detail.upstream` | Upstream |
| `mirror-detail.upstream-state` | Upstream state |
| `mirror-detail.state-ok` | ok |
| `mirror-detail.last-fetch` | last fetch <time> |
| `mirror-detail.no-request` | no request yet |
| `mirror-detail.down-since` | since <time>, <minutes> min |
| `mirror-detail.pull-token` | Pull token |
| `mirror-detail.required` | required |
| `mirror-detail.not-required` | not required |
| `mirror-detail.cache` | Cache |
| `mirror-detail.cache-mode` | mode <mode> |
| `mirror-detail.storage` | Storage |
| `mirror-detail.policy` | Policy |
| `mirror-detail.edit-policy` | Edit policy |
| `mirror-detail.effective` | Effective |
| `mirror-detail.this-mirror` | This mirror |
| `mirror-detail.cooldown` | Cooldown |
| `mirror-detail.dry-run` | Dry run |
| `mirror-detail.install-scripts` | Install scripts |
| `mirror-detail.serve` | Serve |
| `mirror-detail.serve-from-upstream` | from this upstream |
| `mirror-detail.reason` | Reason |
| `mirror-detail.deny-entries` | Deny entries <count> |
| `mirror-detail.allow-entries` | Allow entries <count> |
| `mirror-detail.package` | Package |
| `mirror-detail.version` | Version |
| `mirror-detail.version-every` | every |
| `mirror-detail.level` | Level |
| `mirror-detail.private-namespaces` | Private namespaces |
| `mirror-detail.none-served` | none served |
| `mirror-detail.exemptions` | Exemptions |
| `mirror-detail.exemptions-count` | <in-force> in force, <open> request open |
| `mirror-detail.remove-title` | Remove |
| `mirror-detail.remove-clients` | Clients |
| `mirror-detail.remove-clients-value` | <path> answers not-found |
| `mirror-detail.remove-entries` | Entries |
| `mirror-detail.remove-entries-value` | <deny> deny, <allow> allow, <exemptions> exemption, <pins> pins: removed with the mirror |
| `mirror-detail.remove-cache-value` | blobs only <name> uses: evicted at the next cleanup run |
| `mirror-detail.hash-records` | Hash records |
| `mirror-detail.audit-log` | Audit log |
| `mirror-detail.kept` | kept |
| `mirror-detail.name-again` | Name again |
| `mirror-detail.unavailable` | Mirror unavailable |
| `mirror-detail.no-such-mirror` | no such mirror |
| `mirror-detail.opened-reason` | Reason |
| `mirror-detail.opened-owner` | Owner |
| `mirror-detail.edit` | Edit |
| `mirror-detail.off` | off |
| `mirror-detail.never` | never |
| `mirror-detail.until` | until <time> |
| `mirror-detail.until-label` | until |
| `mirror-detail.unit` | Unit |
| `mirror-detail.unit-days` | days |
| `mirror-detail.unit-hours` | hours |
| `mirror-detail.from-file` | the mirror is set in the config file; change it there |
| `mirror-detail.name-mismatch` | not removed: the name does not match |
| `mirror-detail.not-changed` | not changed: <reason> |
| `mirror-detail.cooldown-invalid` | not changed: cooldown: a whole number from 0 to 3650 in days or hours |
| `mirror-detail.until-invalid` | not changed: dry run: off, never, or until a time such as 2026-12-31 00:00 |
| `mirror-detail.install-scripts-invalid` | not changed: install scripts: flag or block |
| `mirror-detail.add` | Add |
| `mirror-detail.add-deny` | Add deny entry |
| `mirror-detail.add-allow` | Add allow entry |
| `mirror-detail.version-hint` | empty for every version |
| `mirror-detail.remove` | Remove |
| `mirror-detail.remove-confirm` | decides nothing from the next request |
| `mirror-detail.source-file` | config file |
| `mirror-detail.no-such-entry` | no such entry of the database on this mirror |
| `mirror-detail.not-added` | not added: <reason> |
| `mirror-detail.not-removed` | not removed: <reason> |
