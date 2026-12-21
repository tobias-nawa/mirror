# mirror-add

The form that adds a mirror: package type, name, upstream, and the policy it starts with.

Built so far: the form at `/mirrors/new` for an admin, and `Edit` of [mirror-detail](mirror-detail.md) at
`/mirrors/<name>/edit` with the same upstream fields and type and name fixed. The type is chosen with `Choose`, which
loads the form again with the rows of that type, so the page needs no script. `Dry run` and `Install scripts` also
offer `inherited`, which sets no key. An owner field starts with the name of the person. `Edit` sends the ETag the
page read, so a change in between is refused. A message of the core that names a field shows under it, any other
refusal in one line. Not built yet: the column `Effective` (no operation reads the policy of a mirror that does not
exist yet), `Upload .pem` (it needs a script), the line `Upstream test running`, the field messages in German (they
are the text of the core), and `Edit` of the keys that the config file leaves out on a mirror of the file: the core
refuses every change of such a mirror, so its form is off.

| | |
|---|---|
| Web UI | admin web UI, admin port 4477 only |
| Role | admin (`mirrors.write`) |
| Flow | [2. Add an upstream as a mirror](../concepts/02-user-flows.md#2-add-an-upstream-as-a-mirror), steps 2 to 6 |
| Path | `/mirrors/new` |
| Width | web screen, 100 columns at most |

## Normal

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

  Mirrors > Add mirror

  Type            [npm                     v]
  Name            [npm-main________________]   a-z 0-9 -, 1 to 63
  Path            /npm/npm-main/               repository port 6477
  Upstream        [https://registry.npmjs.org/_____________________________]

  Upstream on a private address
  Private host    [________________________]
  CA certificates [-----BEGIN CERTIFICATE-----________________________]  [ Upload .pem ]
                  [____________________________________________________]
                  [ ] Plain HTTP

  Repository port [ ] Pulls without token

  Policy          Effective              Override
  Cooldown        3 days      global     [___] [days v]
  Dry run         off         default    (*) off  ( ) until [____-__-__ __:__] UTC  ( ) never
  Install scripts flag        default    [flag  v]
  Reason          [_____________________________________________]

                                                                        [ Cancel ]  [ Save ]
```

## Empty

The form opens with no type chosen. The rows that depend on the type stay hidden until one is chosen.

```text
  Mirrors > Add mirror

  Type            [choose                  v]
  Name            [________________________]   a-z 0-9 -, 1 to 63
  Upstream        [________________________________________________________]

                                                                        [ Cancel ]  [ Save ]
```

## Without a cooldown: OCI

The types `oci`, `rpm`, `apt`, `apk`, and `pacman` have no cooldown and no dry run, so the form has neither row.

```text
  Type            [oci                     v]
  Name            [oci-main________________]   a-z 0-9 -, 1 to 63
  Path            /oci/oci-main/               repository port 6477
  Upstream        [https://registry-1.docker.io/___________________________]

  Policy          Effective
  Cooldown        none        oci
```

## Opening a strict default

Each setting that opens a strict default gets its own reason and owner, below its field.

```text
  Repository port [x] Pulls without token
  Reason          [public docs build on the lab network__________________]
  Owner           [bob                     v]
```

## A value that relaxes the policy

```text
  Policy          Effective              Override
  Cooldown        3 days      global     [1__] [days v]
  Dry run         off         default    ( ) off  (*) until [2026-12-31 00:00] UTC  ( ) never
  Install scripts flag        default    [flag  v]
  Reason          [_____________________________________________]
! Reason          required: cooldown 1 day is shorter than 3 days; dry run on
```

## Errors

```text
  Name            [npm-main________________]   a-z 0-9 -, 1 to 63
! Name            taken by the mirror npm-main, mirror.toml
  Upstream        [http://registry.npmjs.org/______________________________]
! Upstream        http only for a private host
```

```text
  Upstream        [https://npm.example.org/________________________________]
! Upstream        npm.example.org is on a private address; name it under Private host
```

```text
  Upstream        [https://registry.npmjs.org/_____________________________]
! Upstream test   upstream-unavailable: no answer from registry.npmjs.org. Nothing saved.
```

```text
  Upstream        [https://pypi.org/simple/________________________________]
! Upstream test   the answer is not the npm protocol. Nothing saved.
```

## From the config file

With `ignore_settings = true` under `[database]` the form is off:

```text
  Mirrors > Add mirror

! Add mirror      off: database.ignore_settings = true   mirror.toml
```

When the file sets the cooldown of the package type, the effective value names it:

```text
  Policy          Effective                    Override
  Cooldown        7 days      npm, mirror.toml [___] [days v]
```

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Type | the package types this version supports | the adapters | shows or hides the rows of that type |
| Name | a field | `mirrors.<name>`; 1 to 63 of `a` to `z`, `0` to `9`, `-`, not at the start or end; unique among all mirrors | |
| Path | the path that clients use; follows type and name as they are typed | type, name, `repository.port` | none |
| Upstream | a field for the base address | `mirrors.<name>.upstream`; `https` unless plain HTTP is checked; no user, password, query, or fragment | |
| Private host | the host of the upstream, written again; only for an upstream on a private address | `mirrors.<name>.upstream_private_host` | opens a strict default ([settings that open a strict default](../use/config-reference.md#settings-that-open-a-strict-default)) |
| CA certificates | a text area for the certificates of the certificate authority of that host, in PEM: pasted, or read from a `.pem` file that the browser uploads. Never a path on the host | `upstream_ca_pem`, stored in the database; 1 to 10 `CERTIFICATE` blocks, 64 KiB at most; any other PEM block, such as a private key, is refused; only with a private host. `mirrors.<name>.upstream_ca_file` is set only in the config file; a mirror from the file shows its path read only ([API](../concepts/08-api.md#requests-and-answers)) | `Upload .pem` fills the text area and sends nothing until `Save` |
| Plain HTTP | only with a private host | `mirrors.<name>.upstream_plain_http` | mirror warns at every start |
| Pulls without token | off | `mirrors.<name>.pull_without_token` | opens a strict default; mirror warns at every start when the repository port listens on an address that is not loopback |
| Upstream credentials | not on the form | `upstream_auth`, `upstream_user`, `upstream_secret` ship with [decision 0026](../decisions/0026-encrypt-blobs-from-private-upstreams.md) (planned) | |
| Policy, Effective | the value the mirror gets without an override, and its level: `default`, `global`, the package type, and the file name when the file sets it; `muted` | [inheritance](../concepts/04-policy-model.md#inheritance) | |
| Cooldown override | a number and a unit; not shown for OCI and Linux distribution types | `mirrors.<name>.policy.cooldown` | a value shorter than the effective one needs a reason |
| Dry run | off, until a time, or never; not shown for OCI and Linux distribution types | `mirrors.<name>.policy.dry_run`, `policy.dry_run_until` | on needs a reason; `never` opens a strict default |
| Install scripts | npm only; `flag` or `block`; `flag` is not offered when the package type blocks | `mirrors.<name>.policy.install_scripts` | |
| Reason | one field for the policy of the mirror, required when a value relaxes it: a shorter cooldown, dry run on | `mirrors.<name>.policy.reason`, one per level | goes into the audit log |
| Reason and owner of an opened default | one pair below each field that opens a strict default: private host, plain HTTP, pulls without token, dry run `never`; both required | `<key>_reason`, `<key>_owner` ([settings that open a strict default](../use/config-reference.md#settings-that-open-a-strict-default)) | go into the audit log and onto `security-defaults` |
| Save | `primary` | | checks the input; sends one test request to the upstream through the SSRF-safe client; stores the mirror and its policy in one operation and writes the audit log; opens [mirror-detail](mirror-detail.md) |
| Cancel | | | back to [mirrors-list](mirrors-list.md); nothing is stored |

| State | What the screen shows |
|---|---|
| Normal | the form for the chosen type |
| Empty | type, name, and upstream only |
| Error | a `!` line under the field, `danger`; nothing is stored. Name taken or invalid, `http` without a private host, a private address that is not named, a relaxed value without a reason, a failed test request |
| From the config file | the form is off with `database.ignore_settings`; an effective value names the file |
| Saving | `Upstream test   running` in place of the error line, and `Save` is off |

The test request names the upstream host and the code and never shows text of the upstream response
([user flow 2](../concepts/02-user-flows.md#2-add-an-upstream-as-a-mirror)). The cache settings of a new mirror stay
inherited; they change on `storage`.

## Text keys

| Key | English |
|---|---|
| `mirror-add.title` | Add mirror |
| `mirror-add.edit-title` | Edit |
| `mirror-add.admin-only` | only an admin adds or changes a mirror |
| `mirror-add.off` | off: database.ignore_settings = true |
| `mirror-add.edit-in-file` | the mirror is defined in the config file; change it there and reload |
| `mirror-add.type` | Type |
| `mirror-add.type-choose` | choose |
| `mirror-add.choose` | Choose |
| `mirror-add.name` | Name |
| `mirror-add.name-rule` | a-z 0-9 -, 1 to 63 |
| `mirror-add.path` | Path |
| `mirror-add.path-port` | repository port <port> |
| `mirror-add.upstream` | Upstream |
| `mirror-add.private` | Upstream on a private address |
| `mirror-add.private-host` | Private host |
| `mirror-add.ca-pem` | CA certificates |
| `mirror-add.plain-http` | Plain HTTP |
| `mirror-add.repository-port` | Repository port |
| `mirror-add.pull-without-token` | Pulls without token |
| `mirror-add.opened-reason` | Reason |
| `mirror-add.opened-owner` | Owner |
| `mirror-add.policy` | Policy |
| `mirror-add.cooldown` | Cooldown |
| `mirror-add.unit-days` | days |
| `mirror-add.unit-hours` | hours |
| `mirror-add.inherited-hint` | empty: inherited |
| `mirror-add.inherited` | inherited |
| `mirror-add.no-cooldown` | none for this package type |
| `mirror-add.dry-run` | Dry run |
| `mirror-add.dry-run-off` | off |
| `mirror-add.dry-run-until` | until |
| `mirror-add.dry-run-never` | never |
| `mirror-add.install-scripts` | Install scripts |
| `mirror-add.flag` | flag |
| `mirror-add.block` | block |
| `mirror-add.reason` | Reason |
| `mirror-add.not-saved` | not saved: <reason> |
