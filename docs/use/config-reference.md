# Config reference

Every setting of the mirror config file: key, type, default, allowed values, and one example.

Planned, in part built: the keys of this page are read by `mirror serve` and `mirror config reload`; the settings
in the database are planned. The file is a strict subset of TOML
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
| URL | a string: `https` unless the key says otherwise; no user, password, query, or fragment | `"https://pypi.org/simple/"` |
| secret reference | a string: `"file:<absolute path>"` or `"env:<NAME>"` ([rules](../concepts/07-configuration.md#secrets)) | `"env:MIRROR_OIDC_CLIENT_SECRET"` |
| list | strings in square brackets; a list holds nothing but strings | `["openid", "email"]` |

Names: a role that does not exist, or a mirror name that the file uses and does not define, stops the start and is
an error in `mirror config check`. A package name with a character outside ASCII is an error, and so is a name in a
deny or an allow entry that the rules of its package type refuse.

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

Start settings of the node: they exist only in the file of that node.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `storage.dir` | path | `"mirror-data/storage"` | the storage folder; only the service user may read or write it | `dir = "/var/lib/mirror/storage"` |
| `database.path` | path | `"mirror-data/mirror.db"` | a file outside the storage folder, in a folder that only the service user can open | `path = "/var/lib/mirror/mirror.db"` |
| `database.key_file` | path | `"mirror-data/database.key"` | a file outside the storage folder that only the service user can read | `key_file = "/etc/mirror/database.key"` |
| `database.ignore_settings` | boolean | `false` | `false`; `true`: mirror ignores every setting and every list entry in the database, and the file is the whole truth | `ignore_settings = true` |
| `database.migrate_at_start` | boolean | `true` | `true`: mirror applies pending migrations at the start, after a backup; `false`: mirror refuses to start while a migration is pending | `migrate_at_start = false` |

- The storage folder holds only `blobs/`, `tmp/`, and `quarantine/` (`docs/concepts/09-storage-and-cache.md`).
- Only the storage folder, the folder of `database.path`, the folder of `tls.ca_dir`, and the folders mirror creates
  must be private. mirror creates a missing parent folder private and does not check one that exists, so
  `dir = "/srv/cache"` works with `/srv` at mode 0755 and owner root. An error names the folder with its full path.
- The folder of `database.path` holds the journal files of the database and the backups before a migration. mirror
  creates a missing folder private: mode 0700 on Linux and macOS, and on Windows an access list for the service
  account, SYSTEM, and Administrators that files in it inherit. mirror refuses to start when an existing folder is
  open to anyone else. The fix, on Linux and macOS, then on Windows
  ([icacls](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls); `*S-1-5-18` is
  SYSTEM and `*S-1-5-32-544` is Administrators):

  ```sh
  chmod 700 <folder>
  icacls <folder> /inheritance:r /grant:r "<service account>:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
  icacls <folder> /remove:g <any other account>
  ```
- mirror stores its state only in the built-in database
  ([decision 0032](../decisions/0032-built-in-database-only.md)). No key names a database server. The file is always
  encrypted; no key turns that off. When `mirror serve` creates the key file is in
  [configuration](../concepts/07-configuration.md#secrets).
- With `ignore_settings = true`, users and tokens stay in the database and keep working. The admin web UI shows
  every setting read-only, and the admin API refuses a write to a setting. The ignored values are not deleted. In a
  cluster the key is an agreed setting, the same on every node
  ([decision 0056](../decisions/0056-agreed-settings-from-the-files-of-several-nodes.md)).
- Without it, a value in the database is deleted when the file starts to set the same key
  ([configuration](../concepts/07-configuration.md#which-value-wins)).
- Migrations run forward only, and a failed backup or a failed migration stops the start
  ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)). With `migrate_at_start = false`, the
  command `mirror database migrate` applies them.

## The three servers

Start settings of the node. `<port>` is `repository`, `user`, or `admin`: the repository port, the user port, and the
admin port ([decision 0015](../decisions/0015-three-ports.md)). Each has a table of its own with these keys.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `<port>.addresses` | list of IP addresses | `["127.0.0.1"]` | one listener per entry; an address the host does not have stops the start | `addresses = ["192.0.2.10"]` |
| `<port>.port` | integer | `6477` for `repository`, `5477` for `user`, `4477` for `admin` ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) | 1 to 65535; every port of the node differs | `port = 8443` |
| `<port>.tls` | string | `"mirror-ca"` | `"mirror-ca"`, `"certificate"`, `"proxy"`, `"off"` | `tls = "certificate"` |
| `<port>.tls_cert_file` | path | not set | a certificate chain in PEM; required with `"certificate"`, refused otherwise | `tls_cert_file = "/etc/mirror/tls/user.crt"` |
| `<port>.tls_key_file` | path | not set | a private key in PEM that only the service user can read; required with `"certificate"`, refused otherwise | `tls_key_file = "/etc/mirror/tls/user.key"` |
| `<port>.trusted_proxies` | list of strings | empty | IP addresses, or prefixes such as `"192.0.2.0/28"`, no wider than `/8` for IPv4 and `/32` for IPv6: a client inside a prefix writes its own address into the audit log; required with `"proxy"`, refused otherwise | `trusted_proxies = ["192.0.2.5"]` |
| `user.public_url`, `admin.public_url` | URL | not set | the address of that port as a browser reaches it; `http` only if the `tls` of that port is `"off"` | `public_url = "https://mirror.example.com"` |
| `repository.public_url` | URL | not set | the address of the repository port as package clients reach it, such as through a load balancer or a reverse proxy; the client setup page builds every snippet from it; without it, the first name of `tls.names` with `repository.port`; `http` only if `repository.tls` is `"off"` | `public_url = "https://packages.example.com"` |
| `user.web_ui`, `admin.web_ui` | boolean | `true` | `true`; `false`: the routes of that web UI are not registered | `web_ui = false` |
| `user.api`, `admin.api` | boolean | `true` | `true`; `false`: the routes of that API are not registered | `api = false` |

The TLS mode of a port ([decision 0019](../decisions/0019-tls-on-by-default.md)):

| `tls` | Meaning | Needs |
|---|---|---|
| `"mirror-ca"` | mirror ends TLS with a server certificate that it issues from its own CA | nothing; the names come from `tls.names` |
| `"certificate"` | mirror ends TLS with a certificate of the operator | `tls_cert_file` and `tls_key_file` |
| `"proxy"` | a reverse proxy in front of mirror ends TLS | `trusted_proxies`. mirror accepts connections on that port only from these addresses, and takes the client address from the last entry of the `X-Forwarded-For` header, which the proxy wrote. A client cannot write its own address into the audit log. Every start writes the choice to the audit log. |
| `"off"` | plain HTTP | nothing. mirror logs a warning for that port at every start and reload, and every start writes the choice to the audit log. |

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
- `/livez` (the process answers) and `/readyz` (this node may serve now) answer on the repository port and the user
  port without a token and without content
  ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)). They have no key.
- The cluster port, 10477, is closed and has no key. An operator opens it with a command or in the terminal UI
  ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)). The keys of cluster mode are listed in
  [cluster mode](../concepts/10-cluster-mode.md#settings) and come here when it is built. In a cluster the server
  certificate carries `cluster.name` and the names agreed for the node; `tls.names` is only compared with them.
- The language of a web UI follows the browser, and a user can choose another one, kept in their user record
  ([languages](../concepts/13-languages.md#how-the-language-is-chosen)). It has no key.

The CA of mirror, used by every port in the mode `"mirror-ca"`
([configuration](../concepts/07-configuration.md#the-ca-of-mirror)):

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `tls.names` | list of strings | `["localhost", "127.0.0.1", "::1"]` | the host names and IP addresses under which clients reach mirror; they go into the server certificate. The CA that the first start creates may sign only for these names and the names below them. | `names = ["mirror.example.com", "192.0.2.10"]` |
| `tls.ca_dir` | path | `"mirror-data/ca"` | a folder outside the storage folder that only the service user can read; it holds `ca.crt`, `ca-issuer.crt`, and `ca.key`, and the lock `ca.lock` that a running mirror holds; two mirrors cannot share it | `ca_dir = "/etc/mirror/ca"` |

## How a change takes effect

A table of the file holds start settings of the node or agreed settings
([configuration](../concepts/07-configuration.md#where-a-setting-lives)):

| Kind | Tables |
|---|---|
| start setting of the node | `[storage]`, `[database]`, `[repository]`, `[user]`, `[admin]`, `[tls]`, `[log]`, `[metrics]`, `[host]` |
| agreed setting | `[api]`, `[policy]`, `[types.<type>]`, `[mirrors.<name>]`, `[cache]`, `[[exemptions]]`, `[[malware_releases]]`, `[[pins]]`, `[oidc]`, `[auth]`, `[feed]`, `[update]`, `[alerts]` |

| Class | Changed where | In force |
|---|---|---|
| live | in the admin web UI, in the admin API, or by a command; or in the file | from the next request; for the file, after `mirror config reload` |
| reload | in the file only | after `mirror config reload` |
| restart | in the file only | at the next start; a reload with such a change is refused |

| Keys | Class | Reason |
|---|---|---|
| `storage.dir` | restart | One process owns the storage folder and opens it once, at start. A move under running requests would leave blobs in two places. |
| `database.path`, `database.key_file` | restart | The database is opened with its key once. A second database under running requests would split the hash records and the audit log. |
| `database.ignore_settings` | reload | The settings of the database leave or enter the settings in force together with every other change of the reload. |
| `database.migrate_at_start` | reload | The key is read at the start only. A reload accepts the new value, and it counts from the next start. |
| `<port>.addresses`, `<port>.port` | reload | mirror opens the new listener with every check of the start before it closes the old one. No check is dropped, and requests in progress finish. |
| `<port>.tls`, `<port>.tls_cert_file`, `<port>.tls_key_file`, `<port>.trusted_proxies` | reload | A renewed certificate must not need a restart. New connections get the new settings. |
| `tls.names` | reload | mirror issues a new server certificate from the same CA. Clients keep the CA certificate. A name outside the names the CA may sign for is refused; it needs a new CA from `mirror certs new-ca` ([decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md)). |
| `tls.ca_dir` | restart | The CA is loaded once, at start, and mirror holds the lock `ca.lock` in the folder until it stops. Another CA cuts off every client that trusts the old one, so it is never replaced under a running mirror: `mirror certs new-ca` refuses while a mirror holds the lock. |
| `public_url`, `web_ui`, `api` | reload | The routes of a port are built again and replaced as a whole. |
| `log.level`, `log.format` | reload | |
| `metrics.enabled`, `metrics.port`, `metrics.addresses` | reload | The metrics listener is opened or closed like every other listener. |
| `host.socket_dir`, `host.group`, `host.service` | restart | The socket is opened once, at start. A command finds the running mirror through the folder in the file. |
| `[api]`, `[policy]`, `[types.<type>]`, `[mirrors.<name>]`, `[cache]`, `[[exemptions]]`, `[[malware_releases]]`, `[[pins]]`, `[oidc]`, `[auth]`, `[feed]`, `[update]`, `[alerts]` | live | |

`mirror config reload --check` asks the running mirror whether it can reload the file, and changes nothing.

| Exit code of `mirror config reload --check` | Meaning |
|---|---|
| 0 | the file is valid, and a reload would apply it |
| 1 | the file is not valid, or the mirror on the socket runs with another file |
| 3 | the file is valid, and a key of the class restart has another value: restart mirror to apply it |
| 5 | mirror is not running |

`mirror config reload` itself ends with the same codes. What a reload checks and what a broken file does is in
[configuration](../concepts/07-configuration.md#reload).

## Logging

Start settings of the node. The log goes to stderr and never holds a secret. The audit log is not a log file; it is a
table in the database ([decision 0027](../decisions/0027-audit-log-in-the-database.md)) and has no setting.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `log.level` | string | `"info"` | `"debug"`, `"info"`, `"warn"`, `"error"` | `level = "warn"` |
| `log.format` | string | `"text"` | `"text"`, `"json"` | `format = "json"` |

## Metrics

Start settings of the node. The metrics port is for a monitoring system and is off by default
([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)).

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `metrics.enabled` | boolean | `false` | `false`: no listener; `true`: mirror serves its numbers on the metrics port | `enabled = true` |
| `metrics.port` | integer | `20477` | 1 to 65535; every port of the node differs | `port = 9477` |
| `metrics.addresses` | list of IP addresses | `["127.0.0.1"]` | one listener per entry, as for the three servers | `addresses = ["192.0.2.10"]` |

- The metrics port always uses TLS, with the server certificate from the CA of mirror. It has no plain HTTP.
- Every request needs a token with the scope `metrics.read` (`docs/concepts/05-roles-and-auth.md`).
- No metric names a package, a user, a token, a client address, or a mirror
  ([decision 0053](../decisions/0053-metric-labels-from-fixed-sets.md)). The metrics and the alerts are listed in
  [alerts and metrics](../concepts/12-alerts-and-metrics.md).
- Detailed health and the status endpoint with the active alerts are on the admin port, behind a login or a token
  with the scope `status.read`.

## The local socket

Start settings of the node. Commands and the terminal UI reach the running mirror through a local socket in the socket
folder ([operation on the host](../concepts/11-host-operation.md#the-local-socket)). Whoever can open the socket is an
operator of the host.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `host.socket_dir` | path | not set | an absolute path, so that `mirror serve` and every command find the same folder. A folder that holds nothing but the socket and the lock file `mirror.lock`; on Linux and macOS the path of the socket, `<socket_dir>/mirror.sock`, has at most 100 bytes. Not set: `mirror-data/run` below the working directory. | `socket_dir = "/run/mirror"` |
| `host.group` | string | not set | the name of a group of the operating system, or its number (Linux and macOS) or SID (Windows). Not set: only the service user can open the socket. | `group = "mirror-operators"` |
| `host.service` | string | `"mirror"` | Windows only: the name of the service, 1 to 64 letters, digits, and `-`. The service runs as `NT SERVICE\<name>`, and every command trusts that account. | `service = "mirror-test"` |

- mirror sets the group of the folder to `host.group` and its mode to 0750, or 0700 without a group, on Linux and
  macOS. The socket gets mode 0660, or 0600 without a group.
- A symbolic link in the path of the folder, a parent folder that another account can write, or a folder of another
  owner stops the start. The checks are in
  [operation on the host](../concepts/11-host-operation.md#checks-at-the-start).
- One mirror per socket folder: a second `mirror serve` on the same folder stops at the start.
- Without the key, a command started in another folder finds no socket and says that mirror is not running.

## API

An agreed setting. The other limits of the API are fixed ([the API concept](../concepts/08-api.md#limits)).

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `api.rate_limit` | integer | `20` | `1` to `1000`: the requests per second that one API token may make on one node. The burst is five times the rate; more requests get 429 `rate-limited`. A `checkVersions` call counts one request per 100 versions | `rate_limit = 50` |

## Policy

Agreed settings.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `policy.cooldown` | duration | `"3d"` | `"0"` (no cooldown) or longer | `cooldown = "7d"` |
| `policy.dry_run` | boolean | `false` | `true`: dry run, the policy records what it would block; `false` | `dry_run = true` |
| `policy.dry_run_until` | time, or `"never"` | not set | required with `dry_run = true`, refused otherwise. A time: blocking starts when it passes. `"never"`: a dry run without an end | `dry_run_until = "2026-12-31T00:00:00Z"` |
| `policy.install_scripts` | string | `"flag"` | `"flag"`, `"block"` | `install_scripts = "block"` |
| `policy.reason` | string | not set | text; required where the table relaxes the policy, see below | `reason = "built by our own pipeline"` |
| `policy.allow` | list of entries | empty | see [Allow and deny entries](#allow-and-deny-entries) | see there |
| `policy.deny` | list of entries | empty | see [Allow and deny entries](#allow-and-deny-entries) | see there |
| `policy.serve_private_namespaces` | list of strings | empty | entries of `types.<type>.private_namespaces` of the type of this mirror, written the same way: this mirror serves them from its upstream. An entry that two mirrors name stops the start | `serve_private_namespaces = ["@example-corp/*"]` |
| `policy.allow_malware_release` | boolean | `false` | `false`; `true`: one exact version that the feed reports as malware can be released, see [Releases of reported versions](#releases-of-reported-versions) | `allow_malware_release = true` |
| `policy.approve_own_request` | boolean | `false` | `false`; `true`: a security admin or an admin can approve an own request for an exemption | `approve_own_request = true` |
| `policy.exemption_max_lifetime` | duration | `"30d"` | `"1h"` to `"365d"`: the longest time from the approval of an exemption to its expiry ([decision 0071](../decisions/0071-exemption-max-lifetime.md)) | `exemption_max_lifetime = "7d"` |

| Key | global | package type | mirror | package |
|---|---|---|---|---|
| `policy.cooldown` | yes | `go`, `pypi`, `npm`, `cargo`, `maven`, `nuget` | of these types | yes |
| `policy.dry_run`, `policy.dry_run_until` | yes | `go`, `pypi`, `npm`, `cargo`, `maven`, `nuget` | of these types | no |
| `policy.reason` | yes | yes | yes | yes |
| `policy.install_scripts` | no | `npm` | of the type `npm` | no |
| `policy.allow`, `policy.deny` | no | yes | yes | no |
| `policy.serve_private_namespaces` | no | no | yes | no |
| `policy.allow_malware_release`, `policy.approve_own_request`, `policy.exemption_max_lifetime` | yes | no | no | no |
| `policy.external_sources` | no | no | of the types `npm` and `cargo` | no |

- The types `rpm`, `apt`, `apk`, and `pacman` have no cooldown
  ([decision 0005](../decisions/0005-default-cooldown.md)). The global cooldown and the global dry run do not apply
  to them, and a cooldown or dry run key for one of them stops the start: a dry run changes only the publish time
  check and the cooldown, and a key that does nothing would look like protection.
- For `oci` the cooldown is how long a tag keeps the digest it served after the upstream moved it; a pull by
  digest is never delayed, and a dry run serves a moved tag at once
  ([decision 0081](../decisions/0081-oci-tag-moves-wait-for-the-cooldown.md)).
- A key at a level where it is not allowed stops the start.
- A cooldown may be shorter or longer than the one of the level above
  ([decision 0017](../decisions/0017-operators-set-their-policy.md)). A `policy` table that sets a shorter cooldown
  than the level above, or `dry_run = true`, needs `reason`; for `[policy]` the level above is the built-in
  default. The reason goes into the audit log. Without it the start stops: a relaxed rule must say why it exists. A
  key that opens a strict default has its own reason and owner instead
  ([settings that open a strict default](#settings-that-open-a-strict-default)). They stand at the levels of their
  key.
- A dry run has an end: from the time in `dry_run_until` the policy blocks as with `dry_run = false`, and
  `mirror config check` warns about an end that has passed. A forgotten dry run would be a mirror without a cooldown.
  `"never"` is the written choice of a dry run without an end
  ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)).
- What a dry run covers is defined in `docs/concepts/04-policy-model.md`. A hash mismatch blocks in every mode.
- Changing the default cooldown is a change to a security default
  ([decision 0005](../decisions/0005-default-cooldown.md)).

```toml
[policy]
cooldown = "3d"

[types.pypi.policy]
cooldown = "7d"

[mirrors.npmjs.policy]
cooldown = "7d"
dry_run = true
dry_run_until = "2026-12-31T00:00:00Z"
reason = "see what 7 days would block before builds fail"

[mirrors.npmjs.packages."left-pad".policy]
cooldown = "14d"

[mirrors.npmjs.packages."typescript".policy]
cooldown = "1d"
reason = "the compiler is pinned by a lockfile and reviewed on update"
```

### Dependencies from outside the registry

The npm and Cargo adapters check the dependencies of a version
([decision 0044](../decisions/0044-dependencies-outside-the-registry.md)). The keys are set on a mirror of the type
`npm` or `cargo` only, in `[mirrors.<name>.policy]`; on another level or another type they stop the start.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `policy.external_sources` | string | `"block"` | `"block"`; `"allow"`: this mirror serves a version with a dependency from outside the registry | `external_sources = "allow"` |
| `policy.external_sources_reason` | string | not set | text; required with `"allow"`, refused otherwise. It goes into the audit log | `external_sources_reason = "our tools depend on a pinned git commit"` |
| `policy.external_sources_owner` | string | not set | the person who answers for the setting; required with `"allow"`, refused otherwise | `external_sources_owner = "alice"` |

- A dependency from outside the registry is a git repository, a URL, a local path, bundled dependencies, or a
  shrinkwrap file in npm, and a dependency from another registry in Cargo. The forms are listed in
  `docs/concepts/03-security-defaults.md`.
- The Cargo index cannot carry a `git` or `path` dependency: its `deps` entries name a registry only
  ([index format](https://doc.rust-lang.org/cargo/reference/registry-index.html#json-schema)), and cargo publishes such a dependency with its registry
  version ([multiple locations](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#multiple-locations)). For Cargo the check therefore covers
  dependencies from another registry only.
- Allow entries, exemptions, and dry run do not lift the block.

```toml
[mirrors.npmjs.policy]
external_sources = "allow"
external_sources_reason = "our tools depend on a pinned git commit"
external_sources_owner = "alice"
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

An admin adds and removes entries in the database through the admin API as well (`createDenyEntry` with the scope
`packages.block`, `createAllowEntry` with `policy.write`). They add to the entries of this file and are in force from
the next request. An entry of the file is read only there, and the file wins when both hold the same entry. With
`database.ignore_settings = true` the entries of the database are not used.

```toml
[[mirrors.npmjs.policy.deny]]
package = "event-stream"
version = "3.3.6"
reason = "GHSA-mh6f-8j2x-4483"
```

## Package types

Agreed settings.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `types.<type>.private_namespaces` | list of strings | empty | an exact name, or a prefix that ends in `*` | `private_namespaces = ["@example-corp/*", "example-corp-billing"]` |
| `types.<type>.policy` | table | see [Policy](#policy) | | `[types.npm.policy]` |
| `types.<type>.cache` | table | see [Cache](#cache) | | `[types.oci.cache]` |
| `types.oci.default_mirror` | string | empty | the name of an OCI mirror of the config file | `default_mirror = "docker-hub"` |
| `types.rpm.max_list_bytes`, `types.apt.max_list_bytes`, `types.apk.max_list_bytes`, `types.pacman.max_list_bytes` | size | `"256MiB"` | `"16MiB"` to `"16GiB"`; only for these package types | `max_list_bytes = "1GiB"` |

`types.oci.default_mirror` serves a client that knows only a host, such as the Docker daemon: a path below `/v2/`
whose first segment is no OCI mirror goes to this mirror, with the whole path as the repository. Empty, such a path
is refused. A mirror name wins over a repository of the same first segment
([decision 0079](../decisions/0079-oci-mirrors-under-v2.md)). No mirror may be named after a word of the OCI routes:
`v2`, `_catalog`, `manifests`, `blobs`, `tags`, `referrers`, `uploads`.

`max_list_bytes` bounds the memory of the package lists that a node keeps for one distribution type, over all its
mirrors. mirror measures each list it reads: the bytes of its names, versions, paths, and checksums, and a fixed
cost per package for the structure that holds them. A package of Fedora 44 takes about 400 bytes, so the default
holds about 650,000 such packages; the package list of Fedora 44 updates has about 30,000. Set it from the memory
of the node. Each mirror that holds lists has a fair share: the limit divided by the number of those mirrors. When
a new list does not fit, mirror drops lists that were not used for 5 minutes, and for a mirror within its share
also the lists of the mirror furthest over its share; a mirror over its share drops only its own unused lists. When
that is not enough, the packages of that repository are refused with `size-limit`, the alert `index-full` is
raised, and mirror does not read the list again for 5 minutes
([decision 0082](../decisions/0082-rpm-repositories.md)).

A name in a private namespace is never looked up at an upstream, in any mirror of that type. The one exception is the
mirror whose `policy.serve_private_namespaces` names the entry: it serves the namespace from its upstream, and every
other mirror keeps blocking it ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)).

## Mirrors

Agreed settings.

One table per mirror. The built-in defaults contain no mirror.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `mirrors.<name>` | table name | | 1 to 63 characters: `a` to `z`, `0` to `9`, and `-`, not at the start or end; unique among all mirrors | `[mirrors.npmjs]` |
| `mirrors.<name>.type` | string | required | a package type | `type = "npm"` |
| `mirrors.<name>.upstream` | URL | required | the base address of the upstream. For `pypi` the simple index, the URL that pip takes as `--index-url` ([PEP 503](https://peps.python.org/pep-0503/)); the root of a host is refused. For `rpm` a folder above one or more repositories; a client names the path of its repository below it ([decision 0082](../decisions/0082-rpm-repositories.md)) | `upstream = "https://registry.npmjs.org/"`, `upstream = "https://pypi.org/simple/"` |
| `mirrors.<name>.upstream_auth` | string | `"none"` | `"none"`, `"basic"`, `"bearer"` | `upstream_auth = "basic"` |
| `mirrors.<name>.upstream_user` | string | not set | required with `"basic"`, refused otherwise | `upstream_user = "mirror-reader"` |
| `mirrors.<name>.upstream_secret` | secret reference | not set | required with `"basic"` (the password) and `"bearer"` (the token), refused with `"none"` | `upstream_secret = "file:/etc/mirror/secrets/npm-internal"` |
| `mirrors.<name>.upstream_private_host` | string | not set | the host of `upstream`, written again exactly, without a port: mirror reaches this one host also at a private address | `upstream_private_host = "npm.example.com"` |
| `mirrors.<name>.upstream_ca_file` | path | not set | certificates of a certificate authority in PEM; only with `upstream_private_host` | `upstream_ca_file = "/etc/mirror/tls/internal-ca.crt"` |
| `mirrors.<name>.upstream_plain_http` | boolean | `false` | `false`; `true`: `upstream` is an `http` URL; only with `upstream_private_host` | `upstream_plain_http = true` |
| `mirrors.<name>.upstream_file_hosts` | list of strings | empty | host names in lower case, without a scheme, a port, or a path: mirror also fetches the files that the metadata names from these hosts, over `https` | `upstream_file_hosts = ["files.example.com"]` |
| `mirrors.<name>.upstream_token_servers` | list of strings | empty | only for the type `oci`; host names in lower case, without a scheme, a port, or a path: these hosts may answer a Bearer challenge of the upstream with a token, over `https` | `upstream_token_servers = ["auth.example.com"]` |
| `mirrors.<name>.pull_without_token` | boolean | `false` | `false`; `true`: clients fetch from this mirror without a token | `pull_without_token = true` |
| `mirrors.<name>.policy` | table | see [Policy](#policy) | | `[mirrors.npmjs.policy]` |
| `mirrors.<name>.cache` | table | see [Cache](#cache) | | `[mirrors.npmjs.cache]` |
| `mirrors.<name>.packages."<package>".policy` | table | see [Policy](#policy) | only `cooldown` and `reason` | `[mirrors.npmjs.packages."left-pad".policy]` |

The name is part of the package path: clients reach the mirror `npmjs` at `/npm/npmjs/` on the repository port.

- Without `upstream_private_host`, mirror connects to public addresses only. With it, the named host may have a
  private address; every other host, also the target of a redirect, must still be public
  ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)).
- With `upstream_ca_file`, the certificate of the named host must lead to a certificate in that file, and the
  certificates of the system are not used for this host. Verification is never off.
- `upstream_plain_http = true` and an `http` URL go together: one without the other stops the start. Plain HTTP to a
  public address has no setting.
- mirror fetches a file that the metadata names only from the host of `upstream`, from the file hosts that the
  package type declares for a known public upstream (table below), and from `upstream_file_hosts`. A file on any
  other host is refused with `file-host-refused` and left out of the version list
  ([decision 0045](../decisions/0045-file-hosts-of-an-upstream.md)). The hosts of `upstream_file_hosts` must be
  public, like every host but `upstream_private_host`.
- A registry may answer `401` with a Bearer challenge that names a token server. mirror asks for a token only a
  token server that the package type declares for a known public upstream (`auth.docker.io` for
  `registry-1.docker.io`) or one in `upstream_token_servers`, over `https`, and sends the token only to the host of
  the upstream. A challenge that names any other token server fails with `upstream-unavailable`
  ([decision 0079](../decisions/0079-oci-mirrors-under-v2.md)). A token stays in memory until it expires, for at
  most an hour, and is never logged.
- With `pull_without_token = true`, a request without a token gets every file the mirror serves, also a file that
  mirror has to fetch first. Every check stays in force.
- The three `upstream_auth` keys ship together with the encryption of the files of such an upstream
  ([decision 0026](../decisions/0026-encrypt-blobs-from-private-upstreams.md)). A version before that refuses them.

File hosts that a package type declares for a known public upstream. Every other upstream has none:

| Package type | Upstream host | File hosts | Source |
|---|---|---|---|
| `pypi` | `pypi.org` | `files.pythonhosted.org` | [PyPI API, Predictable URLs](https://docs.pypi.org/api/#predictable-urls) |
| `cargo` | `index.crates.io` | `static.crates.io` | the `dl` field of [index.crates.io/config.json](https://index.crates.io/config.json) ([registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html#index-configuration)) |

npm (`registry.npmjs.org`), the Go module proxy (`proxy.golang.org`), Maven Central (`repo1.maven.org`,
`repo.maven.apache.org`), and NuGet (`api.nuget.org`) serve their files from the host of the metadata.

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

[mirrors.npm-internal]
type = "npm"
upstream = "https://npm.example.com/"
upstream_private_host = "npm.example.com"
upstream_private_host_reason = "our own registry inside the network"
upstream_private_host_owner = "bob"
upstream_ca_file = "/etc/mirror/tls/internal-ca.crt"

[mirrors.npm-internal.policy]
serve_private_namespaces = ["@example-corp/*"]
serve_private_namespaces_reason = "our own packages come from the internal registry"
serve_private_namespaces_owner = "bob"
```

## Cache

Agreed settings.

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

Agreed settings.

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

## Releases of reported versions

Agreed settings.

With `allow_malware_release = true` under `[policy]`, one `[[malware_releases]]` entry releases one exact version
that the malware feed reports, on one mirror
([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)). It never names a whole package, a
prefix, or a range. Every key is required. What the release lifts is defined in `docs/concepts/04-policy-model.md`;
the hash check stays in force.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `mirror` | string | required | the name of a mirror | `mirror = "pypi"` |
| `package` | string | required | the exact package name | `package = "example-tool"` |
| `version` | string | required | one exact version; no range, no pattern | `version = "1.4.2"` |
| `owner` | string | required | the person who answers for the release | `owner = "alice"` |
| `reason` | string | required | text; it goes into the audit log and the alert | `reason = "false report, confirmed by the feed"` |
| `expires` | time | required | a time; after it the version is blocked again and `mirror config check` warns | `expires = "2026-12-22T00:00:00Z"` |

```toml
[policy]
allow_malware_release = true
allow_malware_release_reason = "the feed reports false positives for our build tools"
allow_malware_release_owner = "alice"

[[malware_releases]]
mirror = "pypi"
package = "example-tool"
version = "1.4.2"
owner = "alice"
reason = "false report, confirmed by the feed"
expires = "2026-12-22T00:00:00Z"
```

- mirror raises an alert for each release, when the entry comes into force.
- An entry while `policy.allow_malware_release` is `false` stops the start.
- In the admin web UI a security admin makes the release. For an entry in the file, the review of the file change
  takes that place.

## Pins

Agreed settings.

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

Agreed settings.

OIDC login is off until `oidc.issuer` is set. Then `client_id`, at least one entry in `role_map`, and `public_url`
for every port whose web UI is on are required. The login flow
([decision 0023](../decisions/0023-oidc-own-implementation.md)) and the roles are defined in
`docs/concepts/05-roles-and-auth.md`.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `oidc.issuer` | URL | not set | the issuer address of the identity provider | `issuer = "https://login.example.com/"` |
| `oidc.client_id` | string | not set | the client ID registered at the provider | `client_id = "mirror"` |
| `oidc.client_secret` | secret reference | not set | `file:` or `env:`; left out for a client without a secret | `client_secret = "env:MIRROR_OIDC_CLIENT_SECRET"` |
| `oidc.scopes` | list of strings | `["openid", "profile", "email"]` | must contain `"openid"` ([OpenID Connect Core, 3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)) | `scopes = ["openid", "email", "groups"]` |
| `oidc.role_claim` | string | `"groups"` | the name of the claim that lists the groups of a user | `role_claim = "roles"` |
| `oidc.role_map` | table | empty | group name = role: `"reader"`, `"developer"`, `"security-admin"`, or `"admin"`; an unknown role stops the start | `"mirror-security" = "security-admin"` |
| `oidc.private_host` | string | not set | the host of `issuer`, written again exactly, without a port: mirror reaches this one host also at a private address, as for an upstream | `private_host = "login.example.com"` |
| `oidc.ca_file` | path | not set | certificates of a certificate authority in PEM; only with `private_host` | `ca_file = "/etc/mirror/tls/internal-ca.crt"` |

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

Agreed settings.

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

Agreed settings.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `feed.max_age` | duration | `"24h"` ([security defaults](../concepts/03-security-defaults.md#defaults)) | `"1m"` to `"30d"`; global only; through the admin API, a longer value needs `policy.reason` ([decision 0076](../decisions/0076-feed-max-age-bound.md)) | `max_age = "12h"` |
| `feed.max_archive_size` | size | `"1GiB"` | `"100MB"` or more; global only | `max_archive_size = "2GiB"` |
| `feed.max_changed_records` | integer | `5000` | `1` to `1000000`; global only | `max_changed_records = 20000` |

With feed data older than `feed.max_age`, a version that the feed does not list is blocked
(`docs/concepts/04-policy-model.md`). The first update of a package type downloads the archive of all its records
from the [OSV export](https://google.github.io/osv.dev/data/); later updates fetch the changed records one by one.

## Updates of mirror

Agreed settings.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `update.check` | boolean | `true` | `true`: mirror asks for the signed release information once a day; `false`: it never asks | `check = false` |

mirror reports a new version on the admin dashboard, as an alert, and in the log, and never installs it. A person
installs it with `mirror update` ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)). With
`check = false` no alert says that the installation is on an old version.

## Alerts

Agreed settings.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `alerts.keep_ended` | duration | `"90d"` | `"30d"` or longer; global only | `keep_ended = "180d"` |

An alert that ended, cleared or acknowledged, is deleted after this time; its audit log entries stay. The alerts are
listed in [alerts and metrics](../concepts/12-alerts-and-metrics.md).

## Settings that open a strict default

Each of these is off by default ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md),
[decision 0044](../decisions/0044-dependencies-outside-the-registry.md),
[decision 0045](../decisions/0045-file-hosts-of-an-upstream.md)). A change to one of them is written to the
audit log, and every start writes a `config.start` entry for each one in force, with its value, reason, and owner,
as it does for each `[[malware_releases]]` entry and for a port with `tls = "off"` or `tls = "proxy"`. A reload
writes a `config.reload` entry of the same form for each one that it opens or changes. A start whose entries cannot be written stops. Every one is of the class
live.

| Key | Scope | Opens | What follows |
|---|---|---|---|
| `mirrors.<name>.pull_without_token` | one mirror | pulls without a token | The audit log names the address in place of a token, and every start writes an audit log entry with the reason and the owner. mirror warns at every start when the mirror is served on an address that is not loopback. The cache limits and the request limits bound the use of the disk. |
| `mirrors.<name>.upstream_private_host`, `mirrors.<name>.upstream_ca_file` | one mirror | one named upstream host on a private address | an audit log entry |
| `mirrors.<name>.upstream_plain_http` | one mirror | plain HTTP to that named host | A warning at every start and an audit log entry. Someone in that network can change the metadata that carries the hashes, so the first hash record of a version can be wrong. |
| `mirrors.<name>.upstream_file_hosts` | one mirror | files that the metadata names on the listed hosts | an audit log entry. The hash checks stay in force for these files. |
| `mirrors.<name>.upstream_token_servers` | one mirror of the type `oci` | tokens from the listed token servers | an audit log entry. The token goes only to the host of the upstream. |
| `oidc.private_host`, `oidc.ca_file` | the installation | the identity provider on a private address | an audit log entry |
| `policy.serve_private_namespaces` | one mirror | a private namespace, on the one mirror that serves it | an audit log entry |
| `policy.allow_malware_release`, `[[malware_releases]]` | the switch: the installation; an entry: one exact version on one mirror | a version that the feed reports as malware | an alert for each release; the entry needs an owner, a reason, and an end |
| `policy.dry_run_until` with the value `"never"` | global, package type, or mirror | a dry run without an end | an audit log entry |
| `policy.approve_own_request` | the installation | the approval of an own request for an exemption | an alert for each such approval |
| `policy.external_sources` | one mirror of the type `npm` or `cargo` | versions with a dependency from outside the registry | needs `policy.external_sources_reason` and `policy.external_sources_owner`; an audit log entry. Those dependencies reach the client without the cooldown, the hash check, and the malware check |

Each key in the first column has its own reason and owner, in two keys next to it in the same table:
`<key>_reason` and `<key>_owner`. The pair is required when the key opens the default and refused otherwise. A pair
belongs to one key at one place: two opened keys of one table never share a text, and a key opened at the global
level and for a mirror has a pair at each. For `upstream_ca_file` and `oidc.ca_file` the pair of the host key counts.
An entry of `[[malware_releases]]` has its own `owner` and `reason` already.

| Key | Type | Default | Allowed values | Example |
|---|---|---|---|---|
| `<key>_reason` | string | not set | text; it goes into the audit log and onto the page `security-defaults` | `pull_without_token_reason = "public docs build on the lab network"` |
| `<key>_owner` | string | not set | the person who answers for the opened default | `pull_without_token_owner = "bob"` |

```toml
[mirrors.npm-docs]
type = "npm"
upstream = "https://registry.npmjs.org/"
pull_without_token = true
pull_without_token_reason = "public docs build on the lab network"
pull_without_token_owner = "bob"
```

## Rules without a key

These rules are always on. No key, no command, and no action in a web UI turns them off.

| Rule | It stops |
|---|---|
| The two web UIs and the two APIs need a login, and every change belongs to a user or a token ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) | a machine in the network that changes the policy without an account |
| A version without a publish time is blocked | a fresh release that passes the cooldown because its age is unknown |
| A changed hash for a known version is a block and an alert, and the hash record is never replaced ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) | a file that was replaced at the upstream after its release |
| A file is served only after its hash was verified | a damaged or swapped download |
| A version reported as malware is blocked, also in the cache; a release names one exact version, never a whole package | a known malicious release that was cached before the report |
| An upstream on a public address is reached only over HTTPS, and every redirect is checked again | an upstream answer that sends mirror to an internal service |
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
# A key that opens a strict default needs its own <key>_reason and <key>_owner next to it.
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
# true: mirror ignores every setting in the database, and this file is the whole truth. Users and tokens stay.
# ignore_settings = false
# false: mirror refuses to start while a migration of the database is pending. "mirror database migrate" applies it.
# migrate_at_start = true

# The repository port. Package clients fetch from it.
[repository]
# One listener per entry. "0.0.0.0" is every IPv4 address of the host, "::" every IPv6 address.
# addresses = ["127.0.0.1"]
# port = 6477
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
# port = 5477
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
# port = 4477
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

# The metrics port, for a monitoring system. It always uses TLS and needs a token with the scope "metrics.read".
[metrics]
# enabled = false
# port = 20477
# addresses = ["127.0.0.1"]

# The local socket for the commands. Its folder and group decide who can operate mirror on this host.
[host]
# example: socket_dir = "/run/mirror"
# example: group = "mirror-operators"
# Windows only: the name of the service. It runs as NT SERVICE\<service>.
# service = "mirror"

# The API of the user port and the admin port: the requests per second that one API token may make on one node.
# Bursts of five times the rate are allowed; more requests get 429.
[api]
# rate_limit = 20

# Policy for every mirror. The same keys can be set per package type and per mirror, and the cooldown per package:
# tables [types.<type>.policy], [mirrors.<name>.policy], and [mirrors.<name>.packages."<package>".policy].
[policy]
# A version must have been public for this long before it is served. For oci: how long a moved tag keeps its old
# digest. Not used for rpm, apt, apk, pacman.
# A table that sets a shorter cooldown than the level above, or dry_run = true, needs a reason.
# cooldown = "3d"
# true: dry run. The policy records what it would block. A hash mismatch still blocks.
# A dry run needs its end in dry_run_until: from that time the policy blocks. "never" is a dry run without an end.
# dry_run = false
# example: dry_run_until = "2026-12-31T00:00:00Z"
# true: one exact version that the feed reports as malware can be released, see [[malware_releases]] below.
# allow_malware_release = false
# true: a security admin or an admin can approve an own request for an exemption. Each such approval raises an alert.
# approve_own_request = false
# The longest time from the approval of an exemption to its expiry, 1h to 365d.
# exemption_max_lifetime = "30d"

# Names that are internal. mirror never asks an upstream for them, except on the one mirror that names them in
# serve_private_namespaces.
[types.npm]
# example: private_namespaces = ["@example-corp/*"]

[types.npm.policy]
# "flag" marks packages with install scripts. "block" blocks them.
# install_scripts = "flag"

# The OCI mirror for a client that knows only a host, such as the Docker daemon. Empty: a path below /v2/ without
# a mirror name is refused.
[types.oci]
# example: default_mirror = "docker-hub"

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
# To let clients fetch from a mirror without a token, add "pull_without_token = true" to its table, with
# pull_without_token_reason and pull_without_token_owner.
# mirror then warns at every start when the mirror is served on an address that is not loopback.
#
# A PyPI mirror names the simple index, the URL that pip takes as --index-url, not the root of the host.
# example:
# [mirrors.pypi]
# type = "pypi"
# upstream = "https://pypi.org/simple/"
#
# A mirror for an upstream inside the network that needs a login. The secret is a reference, never the value.
# upstream_private_host names the one host that mirror may reach at a private address.
# The CA file is for a host with a certificate from an internal certificate authority.
# example:
# [mirrors.npm-internal]
# type = "npm"
# upstream = "https://npm.example.com/"
# upstream_private_host = "npm.example.com"
# upstream_private_host_reason = "our own registry inside the network"
# upstream_private_host_owner = "bob"
# upstream_ca_file = "/etc/mirror/tls/internal-ca.crt"
# upstream_auth = "bearer"
# upstream_secret = "file:/etc/mirror/secrets/npm-internal"
#
# The one mirror that serves a private namespace from its upstream. Every other mirror keeps blocking it.
# example:
# [mirrors.npm-internal.policy]
# serve_private_namespaces = ["@example-corp/*"]
# serve_private_namespaces_reason = "our own packages come from the internal registry"
# serve_private_namespaces_owner = "bob"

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

# Release one exact version that the feed reports as malware. Needs allow_malware_release = true in [policy].
# Every key is required, and each release raises an alert.
# example:
# [[malware_releases]]
# mirror = "npmjs"
# package = "example-tool"
# version = "1.4.2"
# owner = "alice"
# reason = "false report, confirmed by the feed"
# expires = "2026-12-22T00:00:00Z"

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
# max_age = "24h"
# The first update of a package type downloads its whole archive, at most this large.
# max_archive_size = "1GiB"
# An update that finds more changed records than this downloads the archive again.
# max_changed_records = 5000

# mirror asks once a day whether a new version exists and reports it. It never installs one.
[update]
# check = true

# An alert that ended is kept this long, then deleted. Its audit log entries stay.
[alerts]
# keep_ended = "90d"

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
