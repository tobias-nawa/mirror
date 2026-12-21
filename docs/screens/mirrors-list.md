# mirrors-list

Every mirror with its package type, cooldown, and state, and a search for a package across the mirrors.

Built so far: both web UIs show the list at `/mirrors`, sorted by name, with the state of each row; the admin web UI
adds the upstream host and `Add mirror` for an admin, off with `database.ignore_settings`. The page reads the mirrors
with `listMirrors` and, on the admin web UI, the upstream of each with `getMirrorConfig`; it is also the start page
of the user web UI. Not built yet: the package search and its results, the `Cache` column (no operation reads the
size of the blobs of a mirror), and the file name next to the `database.ignore_settings` line. A list that cannot be read shows the notice `cannot read` with the reason of the core in place of
`! Mirrors unavailable`.

| | |
|---|---|
| Web UI | user web UI, user port 5477, read only; admin web UI, admin port 4477 |
| Role | reader and higher (`packages.read`). `Add mirror` for an admin only (`mirrors.write`) |
| Flow | [2. Add an upstream as a mirror](../concepts/02-user-flows.md#2-add-an-upstream-as-a-mirror), step 1; [5. Incident response](../concepts/02-user-flows.md#5-incident-response), step 1 |
| Path | `/mirrors`; the start page of the user web UI |
| Width | web screen, 100 columns at most |

## Normal, admin web UI

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

  Mirrors 6                                                                     [ Add mirror ]

  Package  [________________________]  [ Find ]

  Name           Type   Upstream                  Cooldown   Cache      State
  go-main        go     proxy.golang.org          3 days     9.1 GB     ok
  npm-docs       npm    registry.npmjs.org        3 days     0.5 GB     ok
  npm-internal   npm    npm.example.org           3 days     0.3 GB     dry run until 2026-12-31
  npm-main       npm    registry.npmjs.org        3 days     17.6 GB    ok
  oci-main       oci    registry-1.docker.io      none       0 B        ok
! pypi-html      pypi   pypi.org                  7 days     3.7 GB     upstream-unavailable 12 min
```

## Normal, user web UI

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

  Mirrors 6

  Package  [________________________]  [ Find ]

  Name           Type   Cooldown   State
  go-main        go     3 days     ok
  npm-docs       npm    3 days     ok
  npm-internal   npm    3 days     dry run until 2026-12-31
  npm-main       npm    3 days     ok
  oci-main       oci    none       ok
! pypi-html      pypi   7 days     upstream-unavailable 12 min
```

## Package search

```text
  Package  [axios___________________]  [ Find ]

  Package   Mirror     Type   Newest served   Blocked   Last request
  axios     npm-main   npm    1.22.0          0         2026-12-18 11:52 UTC
```

```text
  Package  [plain-crypto-js_________]  [ Find ]

  plain-crypto-js   not requested on any mirror
  Block on    [npm-main              v]   [ Block ]
```

## Empty

```text
  Mirrors 0                                                                     [ Add mirror ]
```

On the user web UI the empty page is `Mirrors 0` alone.

## From the config file

With `ignore_settings = true` under `[database]`, every setting comes from the file, and a mirror cannot be added in
the web UI:

```text
  Mirrors 6                     database.ignore_settings   mirror.toml        [ Add mirror ] off
```

A mirror that the file defines shows in the list like any other; [mirror-detail](mirror-detail.md) names the file.

## Error

```text
  Mirrors

! Mirrors unavailable   the database cannot be read; see the log of mirror
```

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Mirrors count | the number of mirrors | the store | |
| Add mirror | admin only; off with `database.ignore_settings` | role, `database.ignore_settings` | opens [mirror-add](mirror-add.md) |
| Package, Find | a field for a package name | | searches the stored metadata of every mirror the user may see; asks no upstream |
| Name | the mirror name | `mirrors.<name>` | link to [mirror-detail](mirror-detail.md) |
| Type | the package type | `mirrors.<name>.type` | |
| Upstream | the host of the upstream, admin web UI only | `mirrors.<name>.upstream` | |
| Cooldown | the effective cooldown of the mirror; `none` for OCI and Linux distribution types | `policy.cooldown` by [inheritance](../concepts/04-policy-model.md#inheritance) | |
| Cache | the size of the blobs this mirror uses, admin web UI only | node state ([storage and cache](../concepts/09-storage-and-cache.md#storage-folder)) | |
| State | `ok`; `dry run until <date>`; or `upstream-unavailable` with the time since the first failed fetch, with `!` and `danger` | `policy.dry_run`, `policy.dry_run_until`; the last fetch of the upstream | |
| Search result | package, mirror, type, the newest version that is served, the number of blocked versions, the last request | stored metadata and the policy, for the current time | the package is a link to [package-detail](package-detail.md) |
| Not requested | a name that no mirror has stored | | admin web UI: `Block` opens the block form of [package-detail](package-detail.md#block-a-package-mirror-has-not-seen) for the chosen mirror; a security admin or an admin (`packages.block`) |

| State | What the screen shows |
|---|---|
| Normal | one row per mirror, sorted by name |
| Empty | `Mirrors 0`; on the admin web UI with `Add mirror` |
| Error | `! Mirrors unavailable` and no table |
| From the config file | `Add mirror` off with the key and the file |
| A mirror with a problem | `!` on its row; the others stay plain |

The user web UI shows no upstream address and no cache size: a reader decides nothing with them.

## Text keys

| Key | English |
|---|---|
| `mirrors-list.title` | Mirrors <count> |
| `mirrors-list.add` | Add mirror |
| `mirrors-list.add-off` | off |
| `mirrors-list.name` | Name |
| `mirrors-list.type` | Type |
| `mirrors-list.upstream` | Upstream |
| `mirrors-list.cooldown` | Cooldown |
| `mirrors-list.cache` | Cache |
| `mirrors-list.state` | State |
| `mirrors-list.state-ok` | ok |
| `mirrors-list.no-request` | no request yet |
| `mirrors-list.dry-run` | dry run |
| `mirrors-list.dry-run-until` | dry run until <date> |
| `mirrors-list.down-for` | upstream-unavailable <minutes> min |
| `mirrors-list.days` | <days> days |
| `mirrors-list.cooldown-none` | none |

Planned with the package search and the error line:

| Key | English |
|---|---|
| `mirrors-list.package` | Package |
| `mirrors-list.mirror` | Mirror |
| `mirrors-list.newest-served` | Newest served |
| `mirrors-list.blocked` | Blocked |
| `mirrors-list.last-request` | Last request |
| `mirrors-list.not-requested` | not requested on any mirror |
| `mirrors-list.block-on` | Block on |
| `mirrors-list.block` | Block |
| `mirrors-list.unavailable` | Mirrors unavailable |
| `mirrors-list.unavailable-detail` | the database cannot be read; see the log of mirror |
