# Config reference

Every setting of the mirror config file: key, type, default, allowed values, and one example.

Planned: the binary only prints its version today. Every example block is in the proposed format, decision open
([open decisions](../concepts/07-configuration.md#open-decisions)). How the file, the database, and the web UI work
together, and what happens on an error, is in [configuration](../concepts/07-configuration.md).

```sh
mirror config init --output /etc/mirror/mirror.toml    # write the default file at the end of this page
mirror config check --config /etc/mirror/mirror.toml   # check it, start nothing
```

## Types

The types use only what both candidate formats have, so the keys hold for either.

| Type | Written as | Example |
|---|---|---|
| boolean | `true` or `false` | `true` |
| integer | a whole number | `1` |
| string | text in double quotes | `"npm"` |
| duration | a string: a whole number and one unit, `m` (minutes), `h` (hours), or `d` (24 hours); `"0"` needs no unit | `"3d"` |
| size | a string: a whole number and `MB`, `GB`, `TB` (powers of 1000) or `MiB`, `GiB`, `TiB` (powers of 1024) | `"50GB"` |
| percent | a string: a whole number from 0 to 99 and `%` | `"10%"` |
| time | a string: date and time with a zone, as in [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) | `"2026-12-19T00:00:00Z"` |
| path | a string; a relative path counts from the working directory of the process | `"/var/lib/mirror"` |
| IP address | a string: an IPv4 or IPv6 address, no host name | `"127.0.0.1"` |
| URL | a string: `https` only, no user, password, query, or fragment | `"https://pypi.org/simple/"` |
| secret reference | a string: `"file:<absolute path>"` or `"env:<NAME>"` ([rules](../concepts/07-configuration.md#secrets)) | `"env:MIRROR_OIDC_CLIENT_SECRET"` |
| list | values of one type in square brackets | `["openid", "email"]` |

## Levels

The tables `policy` and `cache` can stand at up to four levels. A key means the same at every level. Which level
applies to a request is defined in `docs/concepts/04-policy-model.md`.

| Level | Tables | Example |
|---|---|---|
| global | `[policy]`, `[cache]` | `[policy]` |
| package type | `[types.<type>.policy]`, `[types.<type>.cache]` | `[types.npm.policy]` |
| mirror | `[mirrors.<name>.policy]`, `[mirrors.<name>.cache]` | `[mirrors.npmjs.policy]` |
| package | `[mirrors.<name>.packages."<package>".policy]` | `[mirrors.npmjs.packages."left-pad".policy]` |

`<type>` is the word in the package path `/<type>/<name>/`: `go`, `pypi`, `npm`, `oci`, `cargo`, `maven`, `nuget`,
`rpm`, `apt`, `apk`, or `pacman`. A type that the running version does not support is refused.

## File version

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `version` | integer | required | `1` | `version = 1` |

## Storage and database

Start settings: they exist only in the file.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `storage.dir` | path | `"mirror-data"` | a folder that the service user can write to | `dir = "/var/lib/mirror"` |
| `database.path` | path | `mirror.db` in `storage.dir` | a file path | `path = "/var/lib/mirror/mirror.db"` |
| `database.key_file` | path | `database.key` in `storage.dir` | a file that only the service user can read | `key_file = "/etc/mirror/database.key"` |

The database is always encrypted ([decision 0003](../decisions/0003-sqlite-encrypted-store.md)); no key turns that
off. `docs/concepts/09-storage-and-cache.md` defines what is stored where.

## The two servers

Start settings. `[repository]` is the repository port and `[admin]` is the admin port
([decision 0004](../decisions/0004-two-ports.md)).

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `repository.address` | IP address | `"0.0.0.0"` | any address of the host | `address = "192.0.2.10"` |
| `repository.port` | integer | open decision | 1 to 65535 | open decision |
| `repository.tls_cert_file` | path | not set | a certificate chain in PEM; only together with `tls_key_file` | `tls_cert_file = "/etc/mirror/tls/repository.crt"` |
| `repository.tls_key_file` | path | not set | a private key in PEM that only the service user can read | `tls_key_file = "/etc/mirror/tls/repository.key"` |
| `admin.address` | IP address | `"127.0.0.1"` | any address of the host | `address = "127.0.0.1"` |
| `admin.port` | integer | open decision | 1 to 65535, not the repository port | open decision |
| `admin.tls_cert_file` | path | not set | as for the repository port | `tls_cert_file = "/etc/mirror/tls/admin.crt"` |
| `admin.tls_key_file` | path | not set | as for the repository port | `tls_key_file = "/etc/mirror/tls/admin.key"` |
| `admin.public_url` | URL | not set | the address of the admin port as a browser reaches it; required with `[oidc]` | `public_url = "https://mirror-admin.example.com"` |

- An `admin.address` other than loopback opens administration to the network. That is the operator's explicit choice.
- Without the two TLS keys a server speaks plain HTTP. Whether that is allowed on an address other than loopback is
  defined in `docs/concepts/03-security-defaults.md`.

## Web UI and admin API

Start settings.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `web.enabled` | boolean | `true` | `true`, `false`: the routes of the web UI are not registered | `enabled = false` |
| `api.enabled` | boolean | `true` | `true`, `false`: the routes under `/api/v1` are not registered | `enabled = true` |

With both `false`, the admin port is not opened.

## Logging

Start settings. The log goes to stderr and never holds a secret. The audit log is not a log file; it is in the
database and has no setting.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `log.level` | string | `"info"` | `"debug"`, `"info"`, `"warn"`, `"error"` | `level = "warn"` |
| `log.format` | string | `"text"` | `"text"`, `"json"` | `format = "json"` |

## Policy

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `policy.cooldown` | duration | `"3d"` | `"0"` (no cooldown) or longer | `cooldown = "7d"` |
| `policy.dry_run` | boolean | `false` | `true`: dry run, the policy records what it would block; `false` | `dry_run = true` |
| `policy.install_scripts` | string | `"flag"` | `"flag"`, `"block"` | `install_scripts = "block"` |
| `policy.allow` | list of entries | empty | see [Allow and deny entries](#allow-and-deny-entries) | see there |
| `policy.deny` | list of entries | empty | see [Allow and deny entries](#allow-and-deny-entries) | see there |

| Key | global | package type | mirror | package |
|---|---|---|---|---|
| `policy.cooldown` | yes | `go`, `pypi`, `npm`, `cargo`, `maven`, `nuget` | of these types | yes |
| `policy.dry_run` | yes | yes | yes | no |
| `policy.install_scripts` | no | `npm` | of the type `npm` | no |
| `policy.allow`, `policy.deny` | no | yes | yes | no |

- The types `oci`, `rpm`, `apt`, `apk`, and `pacman` have no cooldown
  ([decision 0005](../decisions/0005-default-cooldown.md)). The global cooldown does not apply to them, and a cooldown
  key for one of them stops the start: a key that does nothing would look like protection.
- A key at a level where it is not allowed stops the start.
- What a dry run covers is defined in `docs/concepts/04-policy-model.md`. A hash mismatch blocks in every mode.
- Changing the default cooldown is a change to a security default
  ([decision 0005](../decisions/0005-default-cooldown.md)).

```toml
[policy]
cooldown = "3d"

[types.pypi.policy]
cooldown = "7d"

[mirrors.npmjs.packages."left-pad".policy]
cooldown = "14d"
```

### Allow and deny entries

What an entry does in a decision is defined in `docs/concepts/04-policy-model.md`.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `package` | string | required | the exact package name of the package type | `package = "event-stream"` |
| `version` | string | not set: every version | one exact version | `version = "3.3.6"` |
| `reason` | string | required | text; it goes into the audit log and the block message | `reason = "GHSA-mh6f-8j2x-4483"` |

```toml
[[mirrors.npmjs.policy.deny]]
package = "event-stream"
version = "3.3.6"
reason = "GHSA-mh6f-8j2x-4483"
```

## Package types

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `types.<type>.private_namespaces` | list of strings | empty | an exact name, or a prefix that ends in `*` | `private_namespaces = ["@example-corp/*", "example-corp-billing"]` |
| `types.<type>.policy` | table | see [Policy](#policy) | | `[types.npm.policy]` |
| `types.<type>.cache` | table | see [Cache](#cache) | | `[types.oci.cache]` |

A name in a private namespace is never looked up at an upstream, in any mirror of that type.

## Mirrors

One table per mirror. The built-in defaults contain no mirror.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `mirrors.<name>` | table name | | 1 to 63 characters: `a` to `z`, `0` to `9`, and `-`, not at the start or end; unique among all mirrors | `[mirrors.npmjs]` |
| `mirrors.<name>.type` | string | required | a package type | `type = "npm"` |
| `mirrors.<name>.upstream` | URL | required | the base address of the upstream | `upstream = "https://registry.npmjs.org/"` |
| `mirrors.<name>.upstream_auth` | string | `"none"` | `"none"`, `"basic"`, `"bearer"` | `upstream_auth = "basic"` |
| `mirrors.<name>.upstream_user` | string | not set | required with `"basic"`, refused otherwise | `upstream_user = "mirror-reader"` |
| `mirrors.<name>.upstream_secret` | secret reference | not set | required with `"basic"` (the password) and `"bearer"` (the token), refused with `"none"` | `upstream_secret = "file:/etc/mirror/secrets/npm-internal"` |
| `mirrors.<name>.policy` | table | see [Policy](#policy) | | `[mirrors.npmjs.policy]` |
| `mirrors.<name>.cache` | table | see [Cache](#cache) | | `[mirrors.npmjs.cache]` |
| `mirrors.<name>.packages."<package>".policy` | table | see [Policy](#policy) | only `cooldown` | `[mirrors.npmjs.packages."left-pad".policy]` |

The name is part of the package path: clients reach the mirror `npmjs` at `/npm/npmjs/` on the repository port.

```toml
[mirrors.npmjs]
type = "npm"
upstream = "https://registry.npmjs.org/"

[mirrors.pypi]
type = "pypi"
upstream = "https://pypi.org/simple/"

[mirrors.pypi.policy]
cooldown = "7d"

[mirrors.go-proxy]
type = "go"
upstream = "https://proxy.golang.org/"
```

## Cache

What each setting does, and the defaults per package type, are defined in `docs/concepts/09-storage-and-cache.md`.
The fixed safety rules of the cache have no key ([decision 0011](../decisions/0011-local-cache-and-safety-rules.md)).

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `cache.mode` | string | `"on"` | `"on"`; `"off"`: pass through, still verified; `"keep"`: never remove | `mode = "keep"` |
| `cache.max_size` | size | `"50GB"` | more than 0 | `max_size = "200GB"` |
| `cache.max_unused` | duration | `"90d"` | longer than `"0"` | `max_unused = "30d"` |
| `cache.min_free_disk` | percent | `"10%"` | `"0%"` to `"99%"` | `min_free_disk = "20%"` |
| `cache.max_artifact_size` | size | per package type | more than 0 | `max_artifact_size = "2GB"` |
| `cache.metadata_ttl` | duration | per package type | `"0"` or longer | `metadata_ttl = "10m"` |
| `cache.stale_if_down` | duration | `"0"` | `"0"`: never use an expired version list; otherwise the longest time to use one while the upstream is down | `stale_if_down = "24h"` |

| Key | global | package type | mirror |
|---|---|---|---|
| `cache.mode`, `cache.max_size`, `cache.max_unused`, `cache.stale_if_down` | yes | no | yes |
| `cache.min_free_disk` | yes | no | no |
| `cache.max_artifact_size`, `cache.metadata_ttl` | yes | yes | yes |

```toml
[cache]
max_size = "200GB"

[types.oci.cache]
max_artifact_size = "10GB"

[mirrors.go-proxy.cache]
mode = "keep"
```

## Exemptions

One `[[exemptions]]` entry lets one exact version through before its cooldown ends. Every key is required: an
exemption without an owner or an end would stay in force unnoticed.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `mirror` | string | required | the name of a mirror | `mirror = "pypi"` |
| `package` | string | required | the exact package name | `package = "urllib3"` |
| `version` | string | required | one exact version; no range, no pattern | `version = "2.8.1"` |
| `owner` | string | required | the person who answers for the exemption | `owner = "alice"` |
| `reason` | string | required | text; it goes into the audit log | `reason = "needed for the release of 2026-12-16"` |
| `expires` | time | required | a time; after it the entry has no effect and `mirror config check` warns | `expires = "2026-12-19T00:00:00Z"` |

```toml
[[exemptions]]
mirror = "pypi"
package = "urllib3"
version = "2.8.1"
owner = "alice"
reason = "needed for the release of 2026-12-16"
expires = "2026-12-19T00:00:00Z"
```

An exemption lifts the cooldown and nothing else (`docs/concepts/04-policy-model.md`).

## Pins

One `[[pins]]` entry keeps a package or a version in the cache; cleanup never removes it.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `mirror` | string | required | the name of a mirror | `mirror = "go-proxy"` |
| `package` | string | required | the exact package name | `package = "golang.org/x/crypto"` |
| `version` | string | not set: every cached version | one exact version | `version = "v0.62.0"` |

```toml
[[pins]]
mirror = "go-proxy"
package = "golang.org/x/crypto"
version = "v0.62.0"
```

## OIDC

OIDC login is off until `oidc.issuer` is set. Then `client_id`, `client_secret`, and `admin.public_url` are required.
Roles and what a user without a mapped role may do are defined in `docs/concepts/05-roles-and-auth.md`.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `oidc.issuer` | URL | not set | the issuer address of the identity provider | `issuer = "https://login.example.com/"` |
| `oidc.client_id` | string | not set | the client ID registered at the provider | `client_id = "mirror"` |
| `oidc.client_secret` | secret reference | not set | `file:` or `env:` | `client_secret = "env:MIRROR_OIDC_CLIENT_SECRET"` |
| `oidc.scopes` | list of strings | `["openid", "profile", "email"]` | must contain `"openid"` ([OpenID Connect Core, 3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)) | `scopes = ["openid", "email", "groups"]` |
| `oidc.role_claim` | string | `"groups"` | the name of the claim that lists the groups of a user | `role_claim = "roles"` |
| `oidc.role_map` | table | empty | group name = role name | `"mirror-admins" = "admin"` |

```toml
[oidc]
issuer = "https://login.example.com/"
client_id = "mirror"
client_secret = "env:MIRROR_OIDC_CLIENT_SECRET"

[oidc.role_map]
"mirror-admins" = "admin"
```

## Rules without a key

These rules are always on. No key, no command, and no action in the web UI turns them off.

| Rule | It stops |
|---|---|
| The web UI and the admin API need a login; the repository port needs a token | a machine in the network that reads packages or changes the policy without an account |
| A version without a publish time is blocked | a fresh release that passes the cooldown because its age is unknown |
| A changed hash for a known version is a block and an alert | a file that was replaced at the upstream after its release |
| A file is served only after its hash was verified | a damaged or swapped download |
| A version reported as malware is blocked, also in the cache | a known malicious release that was cached before the report |
| Upstreams are reached only over HTTPS, only at public addresses, and every redirect is checked again | an upstream answer that sends mirror to an internal service |
| An exemption names one exact version and has an owner, a reason, and an end | an exception that also covers a later, hijacked release |
| The database file is encrypted, and secrets in it are encrypted per field | a copied database file that gives away upstream credentials |
| Admin routes do not exist on the repository port | a package client that reaches administration |

## Default file

`mirror config init` writes this file. It is safe as written: only `version` is set, and every other line shows the
built-in default as a comment. A value that is set here is read-only in the web UI.

```toml
# mirror config file, version 1.
#
# A commented line with a key shows the built-in default. Remove the "#" to set the value in this file.
# A value set in this file is read-only in the web UI. A value not set here can be changed there.
# Lines and blocks marked "example" have no default.
# Check the file before every start: mirror config check

version = 1

# Where mirror keeps the cache and the database.
[storage]
# dir = "mirror-data"

# The database is always encrypted. Back up the key file: without it the database cannot be read.
[database]
# path = "mirror-data/mirror.db"
# key_file = "mirror-data/database.key"

# The repository port. Package clients fetch from it. It has no admin routes.
[repository]
# address = "0.0.0.0"
# port: no default yet, the port numbers are an open decision
# example: tls_cert_file = "/etc/mirror/tls/repository.crt"
# example: tls_key_file = "/etc/mirror/tls/repository.key"

# The admin port: web UI and admin API. An address other than loopback opens administration to the network.
[admin]
# address = "127.0.0.1"
# port: no default yet, the port numbers are an open decision
# example: tls_cert_file = "/etc/mirror/tls/admin.crt"
# example: tls_key_file = "/etc/mirror/tls/admin.key"
# example: public_url = "https://mirror-admin.example.com"

# false: the routes of the web UI are not registered.
[web]
# enabled = true

# false: the routes of the admin API are not registered. With web and api both false, the admin port stays closed.
[api]
# enabled = true

[log]
# level = "info"
# format = "text"

# Policy for every mirror. The same keys can be set per package type and per mirror, and the cooldown per package:
# tables [types.<type>.policy], [mirrors.<name>.policy], and [mirrors.<name>.packages."<package>".policy].
[policy]
# A version must have been public for this long before it is served. Not used for oci, rpm, apt, apk, pacman.
# cooldown = "3d"
# true: dry run. The policy records what it would block. A hash mismatch still blocks.
# dry_run = false

# Names that are internal. mirror never asks an upstream for them.
[types.npm]
# example: private_namespaces = ["@example-corp/*"]

[types.npm.policy]
# "flag" marks packages with install scripts. "block" blocks them.
# install_scripts = "flag"

# Cache limits. The same keys can be set per mirror in [mirrors.<name>.cache].
[cache]
# "on", "off" (pass through, still verified), or "keep" (never remove).
# mode = "on"
# max_size = "50GB"
# Remove a file that nobody fetched for this long.
# max_unused = "90d"
# Keep this share of the disk free.
# min_free_disk = "10%"
# Longest time to use an expired version list while the upstream is down. "0": never.
# stale_if_down = "0"
# max_artifact_size and metadata_ttl: the default depends on the package type
# example: max_artifact_size = "2GB"
# example: metadata_ttl = "10m"

# Mirrors. There is none by default, so nothing is served until one is added here or in the web UI.
# Clients reach this one at /npm/npmjs/ on the repository port.
# example:
# [mirrors.npmjs]
# type = "npm"
# upstream = "https://registry.npmjs.org/"
#
# A mirror for an upstream that needs a login. The secret is a reference, never the value.
# example:
# [mirrors.npm-internal]
# type = "npm"
# upstream = "https://npm.example.com/"
# upstream_auth = "bearer"
# upstream_secret = "file:/etc/mirror/secrets/npm-internal"

# Block a package or one version in a mirror or in a package type.
# example:
# [[mirrors.npmjs.policy.deny]]
# package = "event-stream"
# version = "3.3.6"
# reason = "GHSA-mh6f-8j2x-4483"

# Let one exact version through before its cooldown ends. Every key is required.
# example:
# [[exemptions]]
# mirror = "npmjs"
# package = "undici"
# version = "8.14.1"
# owner = "alice"
# reason = "needed for the release of 2026-12-05"
# expires = "2026-12-07T00:00:00Z"

# Keep a package or a version in the cache.
# example:
# [[pins]]
# mirror = "npmjs"
# package = "left-pad"
# version = "1.3.0"

# Login through an identity provider. Needs public_url in [admin].
# example:
# [oidc]
# issuer = "https://login.example.com/"
# client_id = "mirror"
# client_secret = "env:MIRROR_OIDC_CLIENT_SECRET"
# scopes = ["openid", "profile", "email"]
# role_claim = "groups"
#
# [oidc.role_map]
# "mirror-admins" = "admin"
```
