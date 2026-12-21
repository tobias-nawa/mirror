# Configuration

How mirror gets its settings from a config file, the database, and the admin web UI, and how to run it without a
web UI.

Planned design, in part built: `mirror config init`, `check`, `show`, and `reload` exist; the settings in the
database and the admin web UI do not. The file is a strict subset of TOML
([The format of the file](#the-format-of-the-file)). Every key is in the
[config reference](../use/config-reference.md).

## Run without a web UI

```sh
export MIRROR_CONFIG=/etc/mirror/mirror.toml
mirror config init --output "$MIRROR_CONFIG"   # write the commented default file
mirror config check                            # check the file, start nothing
mirror serve                                   # start, as a service or in a second terminal
mirror config ca                               # print the path and the fingerprint of the CA certificate
mirror certs new-ca                            # with mirror stopped: a new CA for changed tls.names
mirror user add alice --role admin             # create the first user, in the running mirror
mirror token create --kind pull --name ci-runner-1   # print a pull token for a pipeline, once
mirror config reload --check                   # ask whether the running mirror can reload the file
mirror config reload                           # apply a changed file to the running mirror
```

| In the file | Result |
|---|---|
| `web_ui = false` in `[user]` or `[admin]` | The routes of that web UI are not registered. The API of that port stays. |
| `web_ui = false` and `api = false` in `[user]` or `[admin]` | That port is not opened ([decision 0015](../decisions/0015-three-ports.md)). The commands above still work. |
| no config file | The three ports listen on loopback, on 6477 (repository), 5477 (user), and 4477 (admin) ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)), with TLS from the CA of mirror ([decision 0019](../decisions/0019-tls-on-by-default.md)). The metrics port is off, and the cluster port is closed. |

## Where a setting lives

| Place | Holds | Changed by |
|---|---|---|
| Built-in defaults | a value for every setting; `docs/concepts/03-security-defaults.md` lists the ones that protect | a release |
| Config file | any setting, never a user or a token | an editor, then `mirror config reload` |
| Database | settings the file does not set; users and tokens | settings: the admin web UI and the admin API; users and tokens: the web UIs, `mirror user`, and `mirror token`, never an API ([decision 0063](../decisions/0063-the-api-reads-users-and-tokens-and-changes-neither.md)); in force from the next request |

- The path of the file comes from `--config <path>` or, without the flag, from the environment variable
  `MIRROR_CONFIG`. mirror looks in no other place, so a file left in some folder cannot change the policy.
- Without both, mirror runs with the built-in defaults and logs `no config file, using the built-in defaults`. The
  defaults contain no mirror: nothing is served until an admin adds one.
- mirror reads the file at start and at each [reload](#reload). Nothing watches the file: a half-saved file must not
  be applied.
- Settings are changed on the admin port only. The user web UI and the user API change no setting. "The UI" below is
  the admin web UI.
- There are no flags or environment variables for single settings. A third source would bring back the question of
  which one wins.
- At every start and every reload mirror writes to the audit log which keys got another value from the file.

A setting is one of two kinds. The [reference](../use/config-reference.md#how-a-change-takes-effect) names the kind
of every table.

| Kind | Settings | Lives |
|---|---|---|
| start setting of the node | storage, database, the listeners with their switches, TLS, logging, metrics | only in the file of that node |
| agreed setting | policy, package types, mirrors, cache, exemptions, releases, pins, OIDC, login, feed, updates | in the file or in the database, as agreed state |

- A value that the file sets for an agreed setting is applied through the same path as a change from the admin API, at
  the start and at a reload. It stays marked as set by the file.
- A single node is a cluster of one. In a cluster a reload proposes the agreed settings of the file of that node, and
  a start does not ([cluster mode](10-cluster-mode.md#agreed-settings-in-the-file-of-each-node)).
- The cluster port has no key. It is the one listener that is not a start setting: an operator opens it with a command
  or in the terminal UI ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)).

## Which value wins

For each key, the first source in this order that has a value
([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)):

| Order | Source | Example for the global cooldown | Effective | In the admin web UI |
|---|---|---|---|---|
| 1 | config file | the file has `cooldown = "7d"` under `[policy]` | 7 days | read-only, marked "from the config file" |
| 2 | database | the file does not set it; an admin saved 5 days in the UI | 5 days | can be changed |
| 3 | built-in default | nobody set it | 3 days | can be changed, marked "default" |

| Rule | Example |
|---|---|
| The unit is the key. | The file sets `mirrors.npmjs.upstream` and not `mirrors.npmjs.policy.cooldown`. The upstream is read-only in the UI; the cooldown of that mirror can be changed there. |
| A mirror in the file is complete in the file. | `[mirrors.npmjs]` needs `type` and `upstream` in the file. Its optional keys may be left to the UI. |
| Lists are merged by entry. | `[[exemptions]]`, `[[pins]]`, `[[malware_releases]]`, `policy.allow`, `policy.deny`, and `private_namespaces`: entries from the file are read-only, and the UI adds and removes its own. If both hold the same entry, the one from the file counts. |
| Start settings exist only in the file. | Storage, database, the three servers with their switches, the metrics port, TLS, and logging are needed before the database is open, or decide what can be reached at all. The UI, the setup wizard included, shows them read-only with their source. |
| Users and tokens exist only in the database. | The file has no key for a password or a token. |
| The source is decided per key, before inheritance. | The file sets `cooldown = "7d"` under `[policy]`. An admin sets the cooldown of the mirror `npmjs` to 1 day in the UI. These are two keys, so both are in force; `docs/concepts/04-policy-model.md` defines which one applies to a request. To fix the cooldown of a mirror, set it for that mirror in the file. |
| A write to a key from the file is refused. | The UI disables the field. The admin API answers with an error that names the key and the file, and stores nothing. |
| A key that the file starts to set leaves the database. | An admin saved a cooldown of 5 days in the UI, and the file then sets `cooldown = "7d"` under `[policy]`. At the start or at the reload mirror deletes the value in the database, and the audit log entry holds the old value, for a secret only that one was set. When the key leaves the file again, the default applies and not a value that somebody saved long ago. |
| The file can be the whole truth. | `ignore_settings = true` under `[database]` makes mirror ignore every setting and every list entry in the database. Users and tokens stay. The admin web UI then shows every setting read-only, and the admin API refuses a write to a setting; it still removes a setting (`null`), so a setting that stops the start can go, with an audit log entry. Without the key, a mirror or an exemption that was once added in the UI stays in force, and only `mirror config show` reveals it. |
| The settings of a mirror apply to that mirror only. | A setting under `mirrors.<name>.` keeps the package type of the mirror it was saved for, and applies to the mirror of that name in force only while it has that type. For a mirror that is not in force, or that is now of another package type, the settings are not applied, and the start and the reload warn with the name of the mirror. A mirror added through the admin API holds all its keys as its own settings, with the row of its type; they change through `updateMirror`, and `updateSettings` refuses them. |
| A mirror name that the file uses is defined in the file. | An exemption, a pin, or a release in the file for a mirror without a `[mirrors.<name>]` table in the file is an error, also in `mirror config check`, which opens no database. A file that passed the check must not stop the start. An entry for a mirror that was made in the UI is added in the UI. |

## The format of the file

The config file is a strict subset of [TOML 1.0.0](https://toml.io/en/v1.0.0), read by a parser of mirror's own on
the standard library ([decision 0020](../decisions/0020-config-file-format.md)). Every file that mirror accepts is
valid TOML, and a TOML tool reads it with the same values. mirror refuses some valid TOML, and the message says how
to write it.

| Accepted | Refused |
|---|---|
| comments | dotted keys left of `=` |
| `[table]` and `[[list]]` headers with dotted names | inline tables |
| bare and double-quoted keys | empty keys and keys in single quotes |
| strings on one line, in double or single quotes | strings over several lines |
| unsigned decimal integers | floats, dates, and times |
| `true` and `false` | integers with a sign, an underscore, or a base prefix |
| lists of strings | lists of anything but strings |
| | U+0080 to U+009F in a string, and escaped control characters other than `\t`: they could forge a line in a log or a terminal ([decision 0020](../decisions/0020-config-file-format.md#amendment)) |

- An unknown key, a key in another case, a key defined twice, and a value of the wrong type are errors with line and
  column, at the start and at a reload. Nothing is converted from one type to another.
- A file that mirror reads differently from what the operator wrote can turn a control off without a message.
  `Cooldown = "0"` after `cooldown = "7d"` must not set the cooldown to 0.
- A key is named by its path here and in the reference, such as `policy.cooldown`. In the file that is the key
  `cooldown` under the header `[policy]`.

## A broken file stops the start

mirror checks the whole file before it opens the database or a port. If a check fails, it prints every finding to
stderr, exits with code 1, and serves nothing. A mirror that started with part of its file would run without the deny
entry or the longer cooldown that the operator wrote.

| Check | Refused |
|---|---|
| The named file can be read | `MIRROR_CONFIG` points to a path that does not exist |
| Syntax, inside the subset | a missing quote; a key that is defined twice; an inline table |
| The database has its key file | the database exists and the file of `database.key_file` does not |
| The key of encrypted blobs | `blob.key` next to the key file of the database is a link, does not hold 32 bytes, holds only zero bytes, or can be read by others; or it is missing and the storage folder holds `blob-key-id`, or its key id differs from `blob-key-id` |
| `version` | missing; `version = 2` on a binary that reads version 1 |
| Every key and table is known, in the exact spelling | `cooldwon = "7d"`; `Cooldown = "7d"` |
| Types and allowed values | `cooldown = 3`; `mode = "auto"` in `[cache]`; an `http` upstream without `upstream_plain_http` |
| Names are known | a role in `[oidc.role_map]` that does not exist; an exemption for a mirror that the file does not define |
| Keys fit together | a mirror without `upstream`; a cooldown or a dry run on an OCI mirror; `tls = "certificate"` without the two files; a shorter cooldown without `reason`; `pull_without_token = true` without `pull_without_token_reason` and `pull_without_token_owner`; `dry_run = true` without `dry_run_until`; a release while `allow_malware_release` is `false` |
| The CA is complete | the folder of `tls.ca_dir` holds the CA certificate without the CA key |
| Secret references | a plain value where a reference is required; an unset environment variable |

Each finding is one line: the file, the line and column, what is wrong, and what to do.

```text
mirror.toml:1:11: unsupported config version 2. This mirror reads version 1. Use a file with version = 1.
mirror.toml:14:1: unknown key `cooldwon` in [policy]. Fix the key and start again.
mirror.toml:15:1: unknown key `Cooldown` in [policy]. Keys are matched exactly. Write cooldown.
mirror.toml:18:1: dotted key `policy.cooldown`. Write cooldown under the header [policy].
mirror.toml:9:7: user.tls is "certificate" and tls_cert_file is not set. Set both files, or remove the tls line.
mirror.toml:27:1: mirrors.docker-hub.policy.cooldown: the package type oci has no cooldown. Remove the key.
mirror.toml:33:17: oidc.client_secret must be a reference (file: or env:). Move the value to a file, name the file.
```

The last message does not repeat the value: a pasted password must not reach the terminal or the log.

A package name with a character outside ASCII is an error, in `mirror config check`, at the start, and at a reload: a
look-alike letter would match no real package, and no package type takes one. So is a name in a deny or an allow
entry that the rules of the package type refuse (`docs/concepts/04-policy-model.md`, "Entries and exemptions"): an
entry that names no package fails instead of blocking nothing.

`mirror config check` opens no database. The deny and allow entries that the API stored are checked at the start and
at a reload: a mirror whose package type differs from the type its entries were added for stops the start, and a
reload refuses it with exit code 1 and the ids of the entries.

Every port uses TLS without any setting, with a certificate from the CA of mirror
([decision 0019](../decisions/0019-tls-on-by-default.md)). Plain HTTP is never a fallback: a port with `tls = "off"`
is the operator's written choice. mirror logs a warning for that port at every start and reload, and the choice is in
the audit log. Tokens, passwords, and session cookies then cross the network in clear text.

## The CA of mirror

| Question | Answer |
|---|---|
| When is it created | `mirror serve` creates the CA at the first start, when the folder of `tls.ca_dir` holds none of its files: the CA certificate `ca.crt`, the intermediate certificate `ca-issuer.crt`, and the CA key `ca.key`, the key of the intermediate. A part of them stops the start. The key of `ca.crt` is never stored ([decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md)). |
| What do clients get | one file, the CA certificate. `mirror config ca` prints its path and fingerprint. The CA key never leaves the host, except to a voting node of the same cluster ([decision 0055](../decisions/0055-node-keys-joins-and-the-ca-key.md)). |
| What does the start print | at every start the path and the SHA-256 fingerprint of the CA certificate, so the first connection can be checked; at the first start also that the CA was created |
| Which names does the server certificate carry | those of `tls.names`; in a cluster, `cluster.name` and the names agreed for the node ([decision 0055](../decisions/0055-node-keys-joins-and-the-ca-key.md)). A client that uses another name gets a certificate error. |
| Which names may the CA sign for | those of `tls.names` at the first start, and the names below each host name; the CA certificate carries them as name constraints ([decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md)). Both certificates carry them. A start or a reload with a name outside them fails and names it. For such a name, stop mirror and run `mirror certs new-ca`: it creates a CA for the new `tls.names`, and every client needs the new CA certificate. |
| How is a CA replaced | `mirror certs new-ca`, with mirror stopped and after a confirmation, creates a new CA for the `tls.names` of the config file. It deletes the old key and moves the old certificates to a folder `old-<time>` in `tls.ca_dir`. Give every client the new `ca.crt`; once a client trusts it, remove the old `ca.crt` from that client. A running mirror holds the lock `ca.lock` in `tls.ca_dir`, and the command refuses while any mirror holds it. In a cluster, `mirror cluster rotate-ca` ([cluster mode](10-cluster-mode.md#certificates-and-keys)). |
| Which address do clients use | `repository.public_url`, which the client setup page shows. Without it, the first name of `tls.names` with `repository.port`. |
| How is the server certificate renewed | mirror issues it from the CA and renews it by itself. Clients keep the same CA certificate. |

```text
created the certificate authority of this mirror in mirror-data/ca
CA certificate: mirror-data/ca/ca.crt
SHA-256 fingerprint: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

## Reload

`mirror config reload` applies a changed file to the running mirror. Only seven keys need a restart; the
[reference](../use/config-reference.md#how-a-change-takes-effect) says for every key how a change takes effect.

| Step | What happens |
|---|---|
| 1 | The command runs the checks of the start that read only the file. With a finding it stops here. |
| 2 | The command asks the running mirror through the local socket ([decision 0034](../decisions/0034-local-socket-for-commands.md)). The running mirror opens the file once, by its path with symbolic links resolved, and runs every check of the start with the rights of the service: the key file, the TLS files, and the secrets. |
| 3 | A reload that stops serving something runs only confirmed: the command lists what stops and asks on a terminal, or takes `--yes`. |
| 4 | The running mirror opens every new listener. |
| 5 | It writes the audit log entries: one with the keys that changed, their old and new values without secrets, and the operating system user of the caller where the system reports it; and one for each setting that the reload opens, as a start writes it into `config.start`. |
| 6 | It puts all changes in force together, then closes the listeners that are gone. Agreed settings take the same path as a change from the admin API. A request that is being answered finishes with the old settings. |

| Case | Result |
|---|---|
| A check fails, in step 1 or 2 | Nothing changes and the running settings stay in force. The findings name line, column, and reason. Exit code 1. |
| A new listener cannot be opened, for example because the port is in use | Nothing changes, and the old listeners stay open. Exit code 1. |
| A key that needs a restart has another value | The reload is refused as a whole and names the key. Exit code 3. After a reload, the running settings always equal the file. |
| mirror is not running | The command says so. Exit code 5. |
| The caller may not open the socket | The command says so and names the group. Exit code 1. |
| The running mirror was started with another file | The command names both paths, with symbolic links resolved, and nothing changes. Exit code 1. |
| A mirror has another package type than deny or allow entries of the database that were added on it | Nothing changes. The finding names the ids of the entries to remove first. Exit code 1. |
| The file is unchanged | `reloaded <path>: no change`, exit code 0. |
| The reload stops serving something, and nobody confirmed it | Nothing changes. Without a terminal and without `--yes`, exit code 1, and the message names `--yes`. |

- `mirror config reload --check` answers whether the running mirror can reload the file. It runs steps 1 and 2 and
  stops: nothing is put in force, no listener is opened, and no audit log entry is written. The exit code is 0 if a
  reload would work, 1 for a finding, 3 if the file is valid and a key that needs a restart has another value, and 5
  if mirror is not running. A
  port that is in use shows only at the reload itself.
- These stop serving something: a port that closes or moves to other addresses or another port, `web_ui` or `api`
  that turns off, a mirror that is removed or serves another package type, a package type that no mirror serves any
  more, and `auth.local_accounts` that turns off. `--check` lists them under `would stop serving:`.
- A reload reads the files that keys name again. A renewed certificate or CA file shows as the key with
  `(content)` and its SHA-256 fingerprints, old and new. A private key or a secret file shows only
  `content changed`.
- A reload that changes the value, the mirror, the package, the version, or the end of a setting that opens a strict
  default counts as opening it: an audit log entry and the alert `default-opened`, as at a start.
- An `env:` reference is read from the environment of the running process, which a reload cannot change. A new value
  of the variable needs a restart; a `file:` reference is read again at every reload.
- There is no signal for a reload: a signal cannot return the findings to the caller, and Windows has none. A service
  definition calls the command.

## Settings that open a strict default

Seven strict defaults have a setting that is off by default
([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)): pulls without a token for one mirror, an
upstream on a private address and plain HTTP for it, the mirror that serves a private namespace, the release of a
version that the feed reports, a dry run without an end, the approval of an own request, and versions with a
dependency from outside the registry (`policy.external_sources`, with `policy.external_sources_reason` and
`policy.external_sources_owner`). The
[reference](../use/config-reference.md#settings-that-open-a-strict-default) has the key of each and the warning or
alert that follows. Every change to one of them is written to the audit log. Two rules have no setting: the login on
the user port and the admin port, and the block of a version whose hash changed.

Each of these settings has its own reason and its own owner, one pair per key and per place where it is on, never
one text for a whole level: the file has `<key>_reason` and `<key>_owner` next to the key, and the admin web UI asks
for both in the form that opens the default. A key that opens a strict default without both is refused, at the
start, at a reload, and in the admin API.

## Version and unknown keys

- `version = 1` is required. The number is an integer and changes only when a file that was valid stops being valid.
- An unknown version stops the start. A newer file can hold rules that this binary cannot apply.
- Within version 1, keys are only added, each with a default that keeps the behavior. Removing or renaming a key, or
  changing what it means, needs version 2. mirror never rewrites the file.
- An unknown key stops the start, and the message names the key, the line, and the column. A misspelled `cooldown`
  or `deny` would otherwise leave the default in force while the operator believes the stricter rule applies.

## Secrets

A key of the type "secret reference" accepts one of two forms and nothing else:

| Form | The secret is | Refused when |
|---|---|---|
| `"file:<absolute path>"` | the content of the file, without one line break at the end | the path is relative; the file is missing, empty, or not a regular file; on Linux and macOS, group or others can read it, or another user than the one who runs mirror owns it; on Windows, an account other than that user, SYSTEM, and Administrators owns it or has a right on it |
| `"env:<NAME>"` | the value of the environment variable `NAME` of the mirror process | the variable is unset or empty; `NAME` does not match `[A-Z_][A-Z0-9_]*` |

```toml
[mirrors.npm-internal]
type = "npm"
upstream = "https://npm.example.com/"
upstream_auth = "bearer"
upstream_secret = "file:/etc/mirror/secrets/npm-internal"

[oidc]
issuer = "https://login.example.com/"
client_id = "mirror"
client_secret = "env:MIRROR_OIDC_CLIENT_SECRET"

[oidc.role_map]
"mirror-admins" = "admin"
```

- Secret references in version 1: `mirrors.<name>.upstream_secret` and `oidc.client_secret`.
- An upstream URL with a user or a password in it is refused for the same reason.
- mirror resolves a reference at start and at each reload and keeps the secret in memory. It never writes it to the
  database, the log, an API response, or the output of a command.
- The database key and TLS private keys are files named by path (`database.key_file`, `tls_key_file`), under the same
  permission rule.
- The CA key is a file in the folder of `tls.ca_dir`, outside the storage folder and under the same permission rule.
  A client that trusts the CA trusts every certificate that this key signs. No command, log, or API returns it.
- `mirror serve` creates the key file with mode 0600 at the first start, when neither the database nor the key file
  exists. The installer may create it earlier. A database without its key file stops the start: a new key could not
  read it.
- The key of encrypted blobs is the file `blob.key` in the folder of `database.key_file`, under the same permission
  rule (`docs/concepts/09-storage-and-cache.md`, Encrypted blobs). The first start creates it. A key that does not
  belong to the storage folder stops the start; `mirror storage replace-key` replaces a lost one.
- The secret of `upstream_secret` goes only to the origin of `upstream`, never to a file host or a redirect to
  another origin, and the files of that mirror are stored encrypted
  ([decision 0026](../decisions/0026-encrypt-blobs-from-private-upstreams.md)).
- A secret that an admin enters in the admin web UI or sends through the admin API, for a key the file does not set,
  is stored in the database and encrypted per field ([decision 0032](../decisions/0032-built-in-database-only.md)).
  There it is always the secret itself: a value that starts with `file:` or `env:` is refused
  (`secret-reference-refused`), because a caller must not make mirror read a file or a variable of the host. Only the
  config file holds secret references.
- No value from the web UI or the API is read as a path on the host. A key of the type path, such as
  `mirrors.<name>.upstream_ca_file`, is set only in the config file. The web UI and the API take the CA of an upstream
  as PEM content (`upstream_ca_pem`, at most 64 KiB), which is stored in the database (`docs/concepts/08-api.md`).
- On Windows the permission check reads the owner and the access control list of the file
  ([decision 0025](../decisions/0025-windows-acl-with-x-sys.md)). The owner must be the user who runs mirror,
  SYSTEM, or Administrators, and every entry that allows a right other than `SYNCHRONIZE` must name one of them.
  Inherited entries count, deny entries are allowed, and a file without an access list is refused. A file that
  mirror creates on Windows gets an access list for these three only, with inheritance off.

## Commands

Every command reads the same file as `mirror serve`, from `--config` or `MIRROR_CONFIG`. Results go to stdout and
messages to stderr. The roles (`reader`, `developer`, `security-admin`, `admin`), the token kinds, and the scope names
are defined in `docs/concepts/05-roles-and-auth.md`.

A command talks to the running mirror through a local socket on the same machine
([decision 0034](../decisions/0034-local-socket-for-commands.md)). No command opens the database next to the server,
and no command needs a port or a stored token. Who may open the socket may act as an operator of the host.
`mirror config init`, `mirror config check`, and `mirror config ca` read only files and work without a running
mirror; every other `config`, `token`, `user`, `audit`, `session`, `alert`, `cache`, and `blocked` command says so when mirror is not running. The terminal UI uses
the same socket ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)). Operation on the host is defined in
[operation on the host](11-host-operation.md).

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | the config is invalid, or the command could not do what was asked; stderr has the reason |
| 2 | wrong usage: unknown command or flag, or a missing argument (the code the Go [`flag`](https://pkg.go.dev/flag#ErrorHandling) package uses) |
| 3 | `mirror config reload` only, with and without `--check`: the file is valid, and a key that needs a restart has another value. Nothing changed; restart mirror to apply the file. |
| 4 | done, and the state needs a person; for the commands that report state ([operation on the host](11-host-operation.md#exit-codes)) |
| 5 | mirror is not running: no process answers on the local socket. Nothing changed. |

| Command | Does | Prints | Never prints |
|---|---|---|---|
| `mirror config init [--output <path>]` | Writes the commented default file with mode 0600. Without `--output` it writes to stdout. Exit 1 if the path exists; it never overwrites. | the path it wrote | a secret or a value of this machine; the file is the same everywhere |
| `mirror config check [--skip-secrets]` | Runs every check of the start, including reading the secret references. Opens no port and no database, and contacts no upstream. `--skip-secrets` checks only the form of the references, for a machine that does not hold the secrets. | `ok: <path>, version 1, <n> mirrors`, or the findings; warnings keep exit code 0: an expired exemption or release, and a dry run whose end has passed | a secret, also not in a finding |
| `mirror config reload [--yes]` | Applies a changed file to the running mirror, as [Reload](#reload) says. Asks first when the reload stops serving something; `--yes` skips the question. | `reloaded <path>: <n> keys changed`, then one line per key, then `stopped serving:` and one line per stop | a secret, also not as an old or new value |
| `mirror config reload --check` | Asks the running mirror whether it can reload the file, and changes nothing. Exit 0: a reload would work. Exit 1: a finding. Exit 3: the file is valid, and a restart is needed. Exit 5: mirror is not running. | `can reload <path>: <n> keys would change`, then one line per key; or `restart needed`, then one line per key that needs it | a secret, also not as an old or new value |
| `mirror config ca` | Prints where the CA certificate is. Exit 1 if no CA exists yet. | the path of the CA certificate and its SHA-256 fingerprint | the CA key or its content |
| `mirror certs new-ca [--yes]` | Creates a new CA for the `tls.names` of the file, deletes the old CA key, and moves the old CA certificates to a folder `old-<time>` in `tls.ca_dir`. Refuses while a mirror holds `tls.ca_dir`, before the question and after it. Asks first, because every client must then trust the new CA certificate; `--yes` skips the question. | the names, the path and the SHA-256 fingerprint of the new CA certificate, the folder of the old certificates, and the step to remove the old `ca.crt` from each client once it trusts the new one | the CA key or its content |
| `mirror config show` | Prints the effective value of every setting from the file, the database, and the defaults. | one line per key: its path, its value, and `default`, `file`, or `database`; the output is a list, not a config file | a secret: it prints the reference, or `(set in the database)`; no user, token, or key file content |
| `mirror database status` | Shows which migrations of the database are applied and which are pending ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)). Defined in issue #103. | defined in issue #103 | a secret |
| `mirror database migrate` | Applies the pending migrations after a backup, for an installation with `migrate_at_start = false` under `[database]`. Defined in issue #103. | defined in issue #103 | a secret |
| `mirror update` | Installs a new version of mirror, with the rights of the person who starts it and never as a step of the running service ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)). Defined in issue #105. | defined in issue #105 | a secret |
| `mirror token create --kind pull --name <name> [--mirror <name>]... [--expires <duration>]` | Creates a machine pull token for all mirrors, or for the named ones. It expires after `auth.token_expiry` unless `--expires` says otherwise. | the token on stdout and nothing else there; its ID and expiry on stderr | the token a second time: no command, log, or API shows it again |
| `mirror token create --kind api --name <name> --scope <scope>... [--expires <duration>]` | Creates a machine API token with the named scopes. Exit 1 for a scope that no token may hold. | as above | as above |
| `mirror token rotate <id>` | Creates the successor of a machine token. The old one works for `auth.token_rotation_overlap` more. Exit 1 for a personal token: only its owner rotates it. | the new token on stdout | the old token |
| `mirror token list` | Lists the tokens, also expired, revoked, and rotated ones. | ID, name, kind, owner (`machine` or the user name), created by, scopes, mirrors, created, expires, last used, state (`active`, `expired`, `revoked`, `rotated`) | a token or its hash |
| `mirror token revoke <id> [--yes]` | Revokes a token from the next request on, after a question on the terminal or with `--yes`. Exit 1 if the ID is unknown, or without a terminal and without `--yes`. | `revoked <id>` | |
| `mirror audit export [--since <time>] [--until <time>] [--mirror <name>] [--package <name>] [--version <version>] [--user <name> \| --token <id>] [--kind pull\|change\|<kind>] [--json]` | Reads the audit log, filtered, as [audit export](11-host-operation.md#audit-export) says. Writes no entry. | one line per entry: time, actor with the name of a user or token, action, mirror, package, version, result; with `--json` the JSON Lines export with the heads of the nodes | a token or a session; a token appears by its id and name |
| `mirror session list [--user <name>] [--json]` | Lists the login sessions of the web UIs, of every user or of one. | reference, user, port, created, expires, last seen | the value of a session |
| `mirror session end <ref> [--yes] [--json]` | Ends one session after a question on the terminal or with `--yes`; its person is logged out at the next request. Exit 1 if the reference is unknown, or without a terminal and without `--yes`. | `ended <ref>` | the value of a session |
| `mirror alert list [--json]` | Lists the active alerts, the newest first. Writes no entry. | id, severity, kind, count, raised, subject | who acknowledged and the note of an acknowledgment |
| `mirror alert ack <id>... --note <text> [--json]` | Acknowledges alerts of events with the operator as the person, one `alert.acknowledge` entry each ([decision 0051](../decisions/0051-alerts-are-acknowledged-by-a-person.md)). Asks no question: it ends alerts and destroys nothing. An id given twice counts once, and a note of only spaces is refused. Exit 1 if any alert was not acknowledged: unknown, ended, measured, or caused by the operator's own action. Exit 2 without `--note`. | `acknowledged <id>`, or `not acknowledged <id>: <reason>` | a token pasted as an id |
| `mirror blocked list [--since <time>] [--mirror <name>] [--package <name>] [--json]` | Lists the latest `package.block` entry of each mirror, package, and version since `--since` (RFC 3339 or a duration back from now that the running mirror resolves with its own clock; default `7d`, at most `90d`, never in the future), the newest first. These are recorded blocks, not a fresh decision; the repeats of a version count once. Writes no entry. Exit 1 past 10,000 versions; give a later `--since` or a filter. | time, mirror, package, version, code | a token pasted as a name |
| `mirror cache show [--mirror <name>] [--json]` | Shows the use of the cache of this node against its limits: the whole cache against the global `cache.max_size` and `cache.min_free_disk`, then each mirror with its `cache.mode` and its own `cache.max_size`. A mirror whose blobs outlive its config shows as `removed`. Writes no entry. Exit 1 for a name that neither the config nor a blob in the cache has. | mirror, mode, blobs, size, limit | the name of an unknown mirror |
| `mirror user add <name> --role <role>` | Creates a local account. Asks for the password twice on the terminal without echo, or reads it from stdin with `--password-stdin`. Exit 1 if the name exists or the role is unknown. | `added <name>` | the password; no flag takes one, because the process list and the shell history would show it |
| `mirror user list` | Lists the users. | name, role, state, kind of login, last login | a password hash |
| `mirror user set-role <name> <role>`, `set-password <name>`, `disable <name>`, `enable <name>`, `remove <name>` | Changes one user. `set-password` sets a one-time password that the user changes at the next login. Exit 1 if the name is unknown. | one line that says what changed | the password |
| `mirror user break-glass` | Creates the break-glass admin, or replaces its secret if the account exists. | the new secret on stdout, once | the secret a second time |

Every `mirror token`, `mirror user`, and `mirror session` command that changes something writes an audit log entry. The entry names the
operating system user of the caller where the system reports it.

## Open decisions

The file format ([decision 0020](../decisions/0020-config-file-format.md)), the port numbers
([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)), the settings that open a strict default
([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)), the way a command reaches the running
mirror ([decision 0034](../decisions/0034-local-socket-for-commands.md)), and the names the CA may sign for
([decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md)) are decided and written as rules above and
in the reference. The commands for work that is no setting are in
[operation on the host](11-host-operation.md#the-command-list). No point is open.

## Web UI actions and their equivalents

Actions that change something, on the port where [decision 0015](../decisions/0015-three-ports.md) puts them. The
admin web UI also offers what the user web UI offers. A screen may add an action only together with a row here.

| Action | Web UI | Config key or command |
|---|---|---|
| Create the first admin, and optionally the first mirror, at `Finish` of the setup wizard, in one operation | admin | `mirror user add <name> --role admin`; `[mirrors.<name>]` |
| Get the CA certificate and its fingerprint for a client | user | `mirror config ca` |
| Add, change, or remove a mirror | admin | `[mirrors.<name>]` with `type`, `upstream`, `upstream_auth`, `upstream_user`, `upstream_secret`, `upstream_private_host`, `upstream_ca_file`, `upstream_plain_http` |
| Allow pulls without a token for a mirror | admin | `mirrors.<name>.pull_without_token` |
| Set the cooldown globally, for a package type, a mirror, or a package | admin | `policy.cooldown` at that level, with `policy.reason` when it gets shorter |
| Turn the dry run of a policy on or off, with its end | admin | `policy.dry_run` and `policy.dry_run_until` at that level, with `policy.reason` |
| Flag or block npm install scripts | admin | `policy.install_scripts` |
| Allow or deny a package or a version, also during an incident | admin | `policy.allow` and `policy.deny` under `[types.<type>]` or `[mirrors.<name>]`, then a reload |
| Approve or reject a request; grant, shorten, or revoke an exemption | admin | `[[exemptions]]`; the review of the file change is the approval |
| Ask for an exemption; see or withdraw one's own request | user | ask the owner of the config file for an `[[exemptions]]` entry |
| Declare a private namespace; name the mirror that serves it | admin | `types.<type>.private_namespaces`; `policy.serve_private_namespaces` of that mirror, with its own reason and owner |
| Allow releases of reported versions; release one exact version | admin | `policy.allow_malware_release`; `[[malware_releases]]`, where the review of the file change takes the place of the security admin |
| Allow the approval of an own request | admin | `policy.approve_own_request`, with its own reason and owner |
| Change the cache limits and the scrub, globally, for a package type, or for a mirror | admin | `[cache]`, `[types.<type>.cache]`, `[mirrors.<name>.cache]` |
| Pin a package or a version in the cache, or remove the pin | admin | `[[pins]]` |
| Set the maximum feed age, at most 30 days; a longer value needs a reason ([decision 0076](../decisions/0076-feed-max-age-bound.md)) | admin | `feed.max_age` |
| Set up OIDC login and map its groups to roles | admin | `[oidc]`, `[oidc.role_map]`, `public_url` in `[user]` and `[admin]` |
| Change the login settings | admin | `[auth]` |
| Turn the check for a new version of mirror off | admin | `update.check` |
| Add a user, change a role, set a password, disable, enable, or remove a user | admin | `mirror user ...` |
| Create or rotate the break-glass admin | admin | `mirror user break-glass` |
| Create, rotate, list, or revoke a machine token; list or revoke the token of another user, never rotate it | admin | `mirror token ...` |
| Create, rotate, or revoke one's own token | user | none for a personal token; the operator creates a machine token with `mirror token create` |
| Change one's own password | user | `mirror user set-password <name>`, run by the operator |
| See every setting and where it comes from | admin | `mirror config show` |
| Remove a mirror, an entry, or a value that was added in the admin web UI | admin | the admin API; without it `ignore_settings = true` under `[database]` takes all of them out of force |
| Acknowledge one or more alerts of events, with a note | admin | `mirror alert ack <id>... --note <text>` on the local socket; no route of the admin API ([decision 0051](../decisions/0051-alerts-are-acknowledged-by-a-person.md)) |
| Evict a blob, delete a quarantined file | admin | `mirror cache evict`, `mirror quarantine delete` |
| End one's own session | user, admin | none |
| End the sessions of another user | admin | `mirror session end`; no token holds `users.write` |

A change in the file is put in force by `mirror config reload`. An exemption in the file needs no request and no
approval step. Views that change nothing are in the two APIs (`docs/concepts/08-api.md`): mirrors, packages, decisions
with their reasons, and the client setup in the user API; the audit log, the alerts, and the cache use in the admin
API. Their commands are in [operation on the host](11-host-operation.md#the-command-list).
