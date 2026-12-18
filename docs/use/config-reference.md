# Config reference

Every setting of the mirror config file: key, type, default, allowed values, and one example.

Planned: the binary only prints its version today. The file is a strict subset of TOML
([the format of the file](../concepts/07-configuration.md#the-format-of-the-file)). How the file, the database, and
the admin web UI work together, and what happens on an error, is in
[configuration](../concepts/07-configuration.md).

```sh
mirror config init --output /etc/mirror/mirror.toml    # write the default file at the end of this page
mirror config check --config /etc/mirror/mirror.toml   # check it, start nothing
mirror config reload --check --config /etc/mirror/mirror.toml  # ask the running mirror whether it can reload it
mirror config reload --config /etc/mirror/mirror.toml  # apply a changed file to the running mirror
```

## Types

A key is named by its path, such as `policy.cooldown`: in the file that is the key `cooldown` under the header
`[policy]`. A value of another type is an error with line and column; nothing is converted.

| Type | Written as | Example |
|---|---|---|
| boolean | `true` or `false` | `true` |
| integer | a decimal number without a sign, an underscore, or a prefix | `1` |
| string | text on one line, in double or single quotes | `"npm"` |
| duration | a string: a whole number and one unit, `m` (minutes), `h` (hours), or `d` (24 hours); `"0"` needs no unit | `"3d"` |
| size | a string: a whole number and `MB`, `GB`, `TB` (powers of 1000) or `MiB`, `GiB`, `TiB` (powers of 1024) | `"50GB"` |
| percent | a string: a whole number from 0 to 99 and `%` | `"10%"` |
| time | a string, not a TOML date: date and time with a zone, as in [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) | `"2026-12-19T00:00:00Z"` |
| path | a string; a relative path counts from the working directory of the process | `"/var/lib/mirror/storage"` |
| IP address | a string: an IPv4 or IPv6 address, no host name and no port | `"127.0.0.1"` |
| URL | a string: `https` only, no user, password, query, or fragment | `"https://pypi.org/simple/"` |
| secret reference | a string: `"file:<absolute path>"` or `"env:<NAME>"` ([rules](../concepts/07-configuration.md#secrets)) | `"env:MIRROR_OIDC_CLIENT_SECRET"` |
| list | strings in square brackets; a list holds nothing but strings | `["openid", "email"]` |

Names: a mirror name or a role that does not exist stops the start. A package name with a character outside ASCII is
accepted and reported as a warning.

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
| `storage.dir` | path | `"mirror-data/storage"` | the storage folder; only the service user may read or write it | `dir = "/var/lib/mirror/storage"` |
| `database.path` | path | `"mirror-data/mirror.db"` | a file outside the storage folder | `path = "/var/lib/mirror/mirror.db"` |
| `database.key_file` | path | `"mirror-data/database.key"` | a file outside the storage folder that only the service user can read | `key_file = "/etc/mirror/database.key"` |

- The storage folder holds only `blobs/`, `tmp/`, and `quarantine/` (`docs/concepts/09-storage-and-cache.md`).
- The database is always encrypted ([decision 0003](../decisions/0003-sqlite-encrypted-store.md)); no key turns that
  off. When `mirror serve` creates the key file is in
  [configuration](../concepts/07-configuration.md#secrets).

## The three servers

Start settings. `<port>` is `repository`, `user`, or `admin`: the repository port, the user port, and the admin port
([decision 0015](../decisions/0015-three-ports.md)). Each has a table of its own with these keys.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `<port>.addresses` | list of IP addresses | `["127.0.0.1"]` | one listener per entry; an address the host does not have stops the start | `addresses = ["192.0.2.10"]` |
| `<port>.port` | integer | open decision | 1 to 65535; the three ports differ | open decision |
| `<port>.tls` | string | `"mirror-ca"` | `"mirror-ca"`, `"certificate"`, `"proxy"`, `"off"` | `tls = "certificate"` |
| `<port>.tls_cert_file` | path | not set | a certificate chain in PEM; required with `"certificate"`, refused otherwise | `tls_cert_file = "/etc/mirror/tls/user.crt"` |
| `<port>.tls_key_file` | path | not set | a private key in PEM that only the service user can read; required with `"certificate"`, refused otherwise | `tls_key_file = "/etc/mirror/tls/user.key"` |
| `<port>.trusted_proxies` | list of strings | empty | IP addresses, or prefixes such as `"192.0.2.0/28"`; required with `"proxy"`, refused otherwise | `trusted_proxies = ["192.0.2.5"]` |
| `user.public_url`, `admin.public_url` | URL | not set | the address of that port as a browser reaches it; `http` only if the `tls` of that port is `"off"` | `public_url = "https://mirror.example.com"` |
| `user.web_ui`, `admin.web_ui` | boolean | `true` | `true`; `false`: the routes of that web UI are not registered | `web_ui = false` |
| `user.api`, `admin.api` | boolean | `true` | `true`; `false`: the routes of that API are not registered | `api = false` |

The TLS mode of a port ([decision 0019](../decisions/0019-tls-on-by-default.md)):

| `tls` | Meaning | Needs |
|---|---|---|
| `"mirror-ca"` | mirror ends TLS with a server certificate that it issues from its own CA | nothing; the names come from `tls.names` |
| `"certificate"` | mirror ends TLS with a certificate of the operator | `tls_cert_file` and `tls_key_file` |
| `"proxy"` | a reverse proxy in front of mirror ends TLS | `trusted_proxies`. mirror accepts connections on that port only from these addresses, and takes the client address from the last entry of the `X-Forwarded-For` header, which the proxy wrote. A client cannot write its own address into the audit log. |
| `"off"` | plain HTTP | nothing. mirror logs a warning for that port at every start and reload, and the choice is in the audit log. |

- A port without a `tls` key uses `"mirror-ca"`, on every address and also without a config file. Nothing falls back
  to plain HTTP by itself.
- With `"off"`, tokens, passwords, and session cookies cross the network in clear text. The `go` command sends
  credentials from `GOAUTH` only over HTTPS
  ([Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth)). What it means for the login of a web UI
  is in `docs/concepts/05-roles-and-auth.md`.
- Loopback is `127.0.0.0/8` and `::1`. `"0.0.0.0"` is every IPv4 address of the host and `"::"` is every IPv6
  address; neither covers the other family.
- An entry of `admin.addresses` other than loopback opens administration to that network.
- A block message links to the page of the version on the user web UI only if `user.public_url` is set. mirror never
  builds an address from the `Host` header of a request.
- A port with `web_ui` and `api` both `false` is not opened. The repository port has no switch.

The CA of mirror, used by every port in the mode `"mirror-ca"`
([configuration](../concepts/07-configuration.md#the-ca-of-mirror)):

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `tls.names` | list of strings | `["localhost", "127.0.0.1", "::1"]` | the host names and IP addresses under which clients reach mirror; they go into the server certificate | `names = ["mirror.example.com", "192.0.2.10"]` |
| `tls.ca_dir` | path | `"mirror-data/ca"` | a folder outside the storage folder that only the service user can read; it holds `ca.crt` and `ca.key` | `ca_dir = "/etc/mirror/ca"` |

## How a change takes effect

| Class | Changed where | In force |
|---|---|---|
| live | in the admin web UI, in the admin API, or by a command; or in the file | from the next request; for the file, after `mirror config reload` |
| reload | in the file only | after `mirror config reload` |
| restart | in the file only | at the next start; a reload with such a change is refused |

| Keys | Class | Reason |
|---|---|---|
| `storage.dir` | restart | One process owns the storage folder and opens it once, at start. A move under running requests would leave blobs in two places. |
| `database.path`, `database.key_file` | restart | The database is opened with its key once. A second database under running requests would split the hash records and the audit log. |
| `<port>.addresses`, `<port>.port` | reload | mirror opens the new listener with every check of the start before it closes the old one. No check is dropped, and requests in progress finish. |
| `<port>.tls`, `<port>.tls_cert_file`, `<port>.tls_key_file`, `<port>.trusted_proxies` | reload | A renewed certificate must not need a restart. New connections get the new settings. |
| `tls.names` | reload | mirror issues a new server certificate from the same CA. Clients keep the CA certificate. |
| `tls.ca_dir` | restart | The CA is loaded once, at start. Another CA cuts off every client that trusts the old one, so it is never replaced under a running mirror. |
| `public_url`, `web_ui`, `api` | reload | The routes of a port are built again and replaced as a whole. |
| `log.level`, `log.format` | reload | |
| `[policy]`, `[types.<type>]`, `[mirrors.<name>]`, `[cache]`, `[[exemptions]]`, `[[pins]]`, `[oidc]`, `[auth]`, `[feed]` | live | |

`mirror config reload --check` asks the running mirror whether it can reload the file, and changes nothing.

| Exit code of `mirror config reload --check` | Meaning |
|---|---|
| 0 | the file is valid, and a reload would apply it |
| 1 | the file is not valid, or no mirror runs with this file |
| 3 | the file is valid, and a key of the class restart has another value: restart mirror to apply it |

`mirror config reload` itself ends with the same codes. What a reload checks and what a broken file does is in
[configuration](../concepts/07-configuration.md#reload).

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
| `policy.reason` | string | not set | text; required where the table relaxes the policy, see below | `reason = "built by our own pipeline"` |
| `policy.allow` | list of entries | empty | see [Allow and deny entries](#allow-and-deny-entries) | see there |
| `policy.deny` | list of entries | empty | see [Allow and deny entries](#allow-and-deny-entries) | see there |

| Key | global | package type | mirror | package |
|---|---|---|---|---|
| `policy.cooldown` | yes | `go`, `pypi`, `npm`, `cargo`, `maven`, `nuget` | of these types | yes |
| `policy.dry_run` | yes | yes | yes | no |
| `policy.reason` | yes | yes | yes | yes |
| `policy.install_scripts` | no | `npm` | of the type `npm` | no |
| `policy.allow`, `policy.deny` | no | yes | yes | no |

- The types `oci`, `rpm`, `apt`, `apk`, and `pacman` have no cooldown
  ([decision 0005](../decisions/0005-default-cooldown.md)). The global cooldown does not apply to them, and a cooldown
  key for one of them stops the start: a key that does nothing would look like protection.
- A key at a level where it is not allowed stops the start.
- A cooldown may be shorter or longer than the one of the level above
  ([decision 0017](../decisions/0017-operators-set-their-policy.md)). A `policy` table that sets a shorter cooldown
  than the level above, or `dry_run = true`, needs `reason`; for `[policy]` the level above is the built-in default.
  The reason goes into the audit log. Without it the start stops: a relaxed rule must say why it exists.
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

[mirrors.npmjs.packages."typescript".policy]
cooldown = "1d"
reason = "the compiler is pinned by a lockfile and reviewed on update"
```

### Allow and deny entries

What an entry does in a decision is defined in `docs/concepts/04-policy-model.md`.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `package` | string | required | the exact package name; in a deny entry also a name prefix that ends in `*` | `package = "event-stream"` |
| `version` | string | not set: every version | one exact version; not together with a prefix | `version = "3.3.6"` |
| `reason` | string | required | text; it goes into the audit log and, for a deny entry, into the block message | `reason = "GHSA-mh6f-8j2x-4483"` |

An allow entry names a package or one exact version, never a prefix
([decision 0017](../decisions/0017-operators-set-their-policy.md)). It lifts the publish time check and the cooldown,
and no other check.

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
| `mirrors.<name>.packages."<package>".policy` | table | see [Policy](#policy) | only `cooldown` and `reason` | `[mirrors.npmjs.packages."left-pad".policy]` |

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

What each setting does, its range, and the defaults per package type are defined in
`docs/concepts/09-storage-and-cache.md`. The fixed safety rules of the cache have no key
([decision 0011](../decisions/0011-local-cache-and-safety-rules.md)).

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `cache.mode` | string | `"on"` | `"on"`; `"off"`: store nothing, still verify; `"keep"`: never evict | `mode = "keep"` |
| `cache.max_size` | size | `"50GB"` | at least the largest `cache.max_artifact_size` in effect | `max_size = "200GB"` |
| `cache.max_unused` | duration | `"90d"` | `"1d"` or longer | `max_unused = "30d"` |
| `cache.min_free_disk` | percent | `"10%"` | `"1%"` to `"90%"` | `min_free_disk = "20%"` |
| `cache.max_artifact_size` | size | per package type | `"1MB"` up to `cache.max_size` | `max_artifact_size = "2GB"` |
| `cache.metadata_ttl` | duration | per package type | `"0"` (fetch on every request) to `"24h"` | `metadata_ttl = "10m"` |
| `cache.stale_if_down` | duration | `"0"` | `"0"`: off; or `"1m"` to `"7d"`, the longest time to serve metadata past its lifetime while the upstream is down | `stale_if_down = "24h"` |
| `cache.scrub_interval` | duration | `"7d"` | `"1d"` to `"30d"`; the scrub cannot be turned off | `scrub_interval = "3d"` |
| `cache.scrub_rate` | size | `"32MB"` | the most bytes the scrub reads per second; `"1MB"` or more | `scrub_rate = "100MB"` |

| Key | global | package type | mirror |
|---|---|---|---|
| `cache.mode`, `cache.max_size`, `cache.max_unused`, `cache.stale_if_down` | yes | no | yes |
| `cache.max_artifact_size`, `cache.metadata_ttl` | yes | yes | yes |
| `cache.min_free_disk`, `cache.scrub_interval`, `cache.scrub_rate` | yes | no | no |

```toml
[cache]
max_size = "200GB"

[types.oci.cache]
max_artifact_size = "10GB"

[mirrors.go-proxy.cache]
mode = "keep"
```

## Exemptions

One `[[exemptions]]` entry lifts the publish time check and the cooldown for one exact version, and nothing else
(`docs/concepts/04-policy-model.md`). Every key is required: an exemption without an owner or an end would stay in
force unnoticed.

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

An exemption in the file needs no request and no approval; the review of the file change takes their place.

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

OIDC login is off until `oidc.issuer` is set. Then `client_id`, `client_secret`, at least one entry in `role_map`,
and `public_url` for every port whose web UI is on are required. The login flow and the roles are defined in
`docs/concepts/05-roles-and-auth.md`.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `oidc.issuer` | URL | not set | the issuer address of the identity provider | `issuer = "https://login.example.com/"` |
| `oidc.client_id` | string | not set | the client ID registered at the provider | `client_id = "mirror"` |
| `oidc.client_secret` | secret reference | not set | `file:` or `env:` | `client_secret = "env:MIRROR_OIDC_CLIENT_SECRET"` |
| `oidc.scopes` | list of strings | `["openid", "profile", "email"]` | must contain `"openid"` ([OpenID Connect Core, 3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)) | `scopes = ["openid", "email", "groups"]` |
| `oidc.role_claim` | string | `"groups"` | the name of the claim that lists the groups of a user | `role_claim = "roles"` |
| `oidc.role_map` | table | empty | group name = role: `"reader"`, `"developer"`, `"security-admin"`, or `"admin"`; an unknown role stops the start | `"mirror-security" = "security-admin"` |

```toml
[oidc]
issuer = "https://login.example.com/"
client_id = "mirror"
client_secret = "env:MIRROR_OIDC_CLIENT_SECRET"

[oidc.role_map]
"mirror-admins" = "admin"
"mirror-security" = "security-admin"
"engineering" = "developer"
```

## Login and tokens

The rules behind these settings, and the numbers that no setting changes, are in
`docs/concepts/05-roles-and-auth.md`. Every range ends at the default or is stricter, except the expiry of a new
token.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `auth.local_accounts` | boolean | `true` | `true`; `false`: no login with a local account | `local_accounts = false` |
| `auth.token_expiry` | duration | `"90d"` | `"1d"` up to `auth.token_max_expiry`; the expiry of a new token when none is given | `token_expiry = "30d"` |
| `auth.token_max_expiry` | duration | `"365d"` | `"1d"` to `"365d"`; the longest expiry a token can get | `token_max_expiry = "180d"` |
| `auth.token_rotation_overlap` | duration | `"24h"` | `"0"` to `"7d"`; how long a rotated token still works | `token_rotation_overlap = "1h"` |
| `auth.max_session_age` | duration | `"12h"` | `"15m"` to `"12h"`; a session ends this long after the login | `max_session_age = "8h"` |
| `auth.idle_timeout` | duration | `"30m"` | `"5m"` to `"30m"`; a session ends after this time without a request | `idle_timeout = "15m"` |
| `auth.password_min_length` | integer | `15` | `15` to `128`; the shortest password of a local account | `password_min_length = 20` |

## Feed

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `feed.max_age` | duration | the value in `docs/concepts/03-security-defaults.md` | longer than `"0"`; global only | `max_age = "12h"` |

With feed data older than `feed.max_age`, a version that the feed does not list is blocked
(`docs/concepts/04-policy-model.md`).

## Rules without a key

These rules are always on. No key, no command, and no action in a web UI turns them off.

| Rule | It stops |
|---|---|
| The two web UIs and the two APIs need a login; every route of the repository port except the bare `/healthz` needs a token; unless open decision 1 of `docs/concepts/03-security-defaults.md` changes it | a machine in the network that reads packages or changes the policy without an account |
| A version without a publish time is blocked | a fresh release that passes the cooldown because its age is unknown |
| A changed hash for a known version is a block and an alert | a file that was replaced at the upstream after its release |
| A file is served only after its hash was verified | a damaged or swapped download |
| A version reported as malware is blocked, also in the cache | a known malicious release that was cached before the report |
| Upstreams are reached only over HTTPS, only at public addresses, and every redirect is checked again; unless open decision 3 of `docs/concepts/03-security-defaults.md` changes it | an upstream answer that sends mirror to an internal service |
| An exemption names one exact version, has an owner, a reason, and an end, and lifts only the publish time check and the cooldown | an exception that also covers a later, hijacked release |
| The database file is encrypted, and secrets in it are encrypted per field | a copied database file that gives away upstream credentials |
| Routes that change settings exist only on the admin port | a package client, or a stolen password on the user port, that reaches administration |

## Default file

`mirror config init` writes this file. It is safe as written: only `version` is set, and every other line shows the
built-in default as a comment. A value that is set here is read-only in the admin web UI.

```toml
# mirror config file, version 1.
#
# A commented line with a key shows the built-in default. Remove the "#" to set the value in this file.
# A value set in this file is read-only in the admin web UI. A value not set here can be changed there.
# Lines and blocks marked "example" have no default.
# Check a changed file with "mirror config check" and apply it with "mirror config reload".

version = 1

# The storage folder: cached files, downloads in progress, and quarantined files. Nothing else.
[storage]
# dir = "mirror-data/storage"

# The database is always encrypted. Database and key file are outside the storage folder.
# Back up the key file: without it the database cannot be read.
[database]
# path = "mirror-data/mirror.db"
# key_file = "mirror-data/database.key"

# The repository port. Package clients fetch from it.
[repository]
# One listener per entry. "0.0.0.0" is every IPv4 address of the host, "::" every IPv6 address.
# addresses = ["127.0.0.1"]
# port: no default yet, the port numbers are an open decision
# TLS mode of this port:
#   "mirror-ca": mirror ends TLS with a certificate from its own CA (see [tls])
#   "certificate": mirror ends TLS with the two files below
#   "proxy": a reverse proxy ends TLS; only the addresses in trusted_proxies may connect
#   "off": plain HTTP; tokens and passwords cross the network in clear text, and mirror warns at every start
# tls = "mirror-ca"
# example: tls_cert_file = "/etc/mirror/tls/repository.crt"
# example: tls_key_file = "/etc/mirror/tls/repository.key"
# example: trusted_proxies = ["192.0.2.5"]

# The user port: user web UI and user API, for readers and developers. It changes no setting.
[user]
# addresses = ["127.0.0.1"]
# port: no default yet, the port numbers are an open decision
# tls = "mirror-ca"
# example: tls_cert_file = "/etc/mirror/tls/user.crt"
# example: tls_key_file = "/etc/mirror/tls/user.key"
# example: trusted_proxies = ["192.0.2.5"]
# The address of this port as a browser reaches it. A block message links to it.
# example: public_url = "https://mirror.example.com"
# false: the routes are not registered. With both false, the port stays closed.
# web_ui = true
# api = true

# The admin port: admin web UI and admin API. An address other than loopback opens administration to that network.
[admin]
# addresses = ["127.0.0.1"]
# port: no default yet, the port numbers are an open decision
# tls = "mirror-ca"
# example: tls_cert_file = "/etc/mirror/tls/admin.crt"
# example: tls_key_file = "/etc/mirror/tls/admin.key"
# example: trusted_proxies = ["192.0.2.5"]
# example: public_url = "https://mirror-admin.example.com"
# web_ui = true
# api = true

# The CA of mirror. It signs the server certificate of every port in the mode "mirror-ca".
# Give clients the file ca.crt from this folder ("mirror config ca" prints its path and fingerprint). Never ca.key.
[tls]
# The names and addresses under which clients reach mirror. They go into the server certificate.
# names = ["localhost", "127.0.0.1", "::1"]
# ca_dir = "mirror-data/ca"

[log]
# level = "info"
# format = "text"

# Policy for every mirror. The same keys can be set per package type and per mirror, and the cooldown per package:
# tables [types.<type>.policy], [mirrors.<name>.policy], and [mirrors.<name>.packages."<package>".policy].
[policy]
# A version must have been public for this long before it is served. Not used for oci, rpm, apt, apk, pacman.
# A table that sets a shorter cooldown than the level above, or dry_run = true, needs a reason.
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
# "on", "off" (store nothing, still verify), or "keep" (never evict).
# mode = "on"
# max_size = "50GB"
# Evict a file that was not served for this long.
# max_unused = "90d"
# Keep this share of the disk free.
# min_free_disk = "10%"
# Longest time to serve metadata past its lifetime while the upstream is down. "0": off.
# stale_if_down = "0"
# Read and check every stored file once in this time, at most this many bytes per second.
# scrub_interval = "7d"
# scrub_rate = "32MB"
# max_artifact_size and metadata_ttl: the default depends on the package type
# example: max_artifact_size = "2GB"
# example: metadata_ttl = "10m"

# Mirrors. There is none by default, so nothing is served until one is added here or in the admin web UI.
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

# Block a package, one version, or every name with a prefix ("example-*") in a mirror or in a package type.
# example:
# [[mirrors.npmjs.policy.deny]]
# package = "event-stream"
# version = "3.3.6"
# reason = "GHSA-mh6f-8j2x-4483"

# Lift the publish time check and the cooldown for one exact version. Every key is required.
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

# Login and tokens.
[auth]
# local_accounts = true
# A new token expires after this time unless it gets its own expiry.
# token_expiry = "90d"
# No token can get a longer expiry than this.
# token_max_expiry = "365d"
# A rotated token still works for this long.
# token_rotation_overlap = "24h"
# A session ends this long after the login, and after this time without a request.
# max_session_age = "12h"
# idle_timeout = "30m"
# The shortest password of a local account.
# password_min_length = 15

# The malware feed. With older feed data, a version that the feed does not list is blocked.
[feed]
# max_age: the default is not set yet
# example: max_age = "12h"

# Login through an identity provider. Needs public_url in [user] and [admin] and one entry in the role map.
# Roles: "reader", "developer", "security-admin", "admin".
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
# "mirror-security" = "security-admin"
```
