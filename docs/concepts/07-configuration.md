# Configuration

How mirror gets its settings from a config file, the database, and the web UI, and how to run it without the web UI.

Planned design: the binary only prints its version today. Every example block is in the proposed format, decision
open ([Open decisions](#open-decisions)). Every key is in the [config reference](../use/config-reference.md).

## Run without the web UI

```sh
export MIRROR_CONFIG=/etc/mirror/mirror.toml
mirror config init --output "$MIRROR_CONFIG"   # write the commented default file
mirror config check                            # check the file, start nothing
mirror user add alice --role admin             # create the first user
mirror token create --name ci-build            # print a token for a pipeline, once
mirror serve                                   # start
```

| In the file | Result |
|---|---|
| `web.enabled = false` | The routes of the web UI are not registered. The admin API stays on the admin port. |
| `web.enabled = false` and `api.enabled = false` | The admin port is not opened. The commands above still work. |

## Where a setting lives

| Place | Holds | Changed by |
|---|---|---|
| Built-in defaults | a value for every setting; `docs/concepts/03-security-defaults.md` lists the ones that protect | a release |
| Config file | any setting, never a user or a token | an editor, then a restart |
| Database | settings the file does not set; users and tokens | the web UI, the admin API, `mirror user`, `mirror token` |

- The path of the file comes from `--config <path>` or, without the flag, from the environment variable
  `MIRROR_CONFIG`. mirror looks in no other place, so a file left in some folder cannot change the policy.
- Without both, mirror runs with the built-in defaults and logs `no config file, using the built-in defaults`. The
  defaults contain no mirror: nothing is served until an admin adds one.
- mirror reads the file once, at start. A changed file takes effect at the next start.
- There are no flags or environment variables for single settings. A third source would bring back the question of
  which one wins.
- At every start mirror writes to the audit log which keys got another value from the file since the last start.

## Which value wins

For each key, the first source in this order that has a value
([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)):

| Order | Source | Example for the global cooldown | Effective | In the web UI |
|---|---|---|---|---|
| 1 | config file | the file has `policy.cooldown = "7d"` | 7 days | read-only, marked "from the config file" |
| 2 | database | the file does not set it; an admin saved 5 days in the UI | 5 days | can be changed |
| 3 | built-in default | nobody set it | 3 days | can be changed, marked "default" |

| Rule | Example |
|---|---|
| The unit is the key. | The file sets `mirrors.npmjs.upstream` and not `mirrors.npmjs.policy.cooldown`. The upstream is read-only in the UI; the cooldown of that mirror can be changed there. |
| A mirror in the file is complete in the file. | `[mirrors.npmjs]` needs `type` and `upstream` in the file. Its optional keys may be left to the UI. |
| Lists are merged by entry. | `[[exemptions]]`, `[[pins]]`, `policy.allow`, `policy.deny`, and `private_namespaces`: entries from the file are read-only, and the UI adds and removes its own. If both hold the same entry, the one from the file counts. |
| Start settings exist only in the file. | Storage, database, the two servers, `web.enabled`, `api.enabled`, and logging are needed before the database is open. The UI shows them read-only. |
| Users and tokens exist only in the database. | The file has no key for a password or a token. |
| The source is decided per key, before inheritance. | The file sets `policy.cooldown = "7d"`. An admin sets the cooldown of the mirror `npmjs` to 1 day in the UI. These are two keys, so both are in force; `docs/concepts/04-policy-model.md` defines which one applies to a request. To fix the cooldown of a mirror, set it for that mirror in the file. |
| A write to a key from the file is refused. | The UI disables the field. The admin API answers with an error that names the key and the file, and stores nothing. |
| An entry that points to nothing has no effect. | An exemption in the file for a mirror that was removed in the UI is ignored and listed as a warning at start and in `mirror config show`. |

## A broken file stops the start

mirror checks the whole file before it opens the database or a port. If a check fails, it prints every finding to
stderr, exits with code 1, and serves nothing. A mirror that started with part of its file would run without the deny
entry or the longer cooldown that the operator wrote.

| Check | Refused |
|---|---|
| The named file can be read | `MIRROR_CONFIG` points to a path that does not exist |
| Syntax | a missing quote; a key that is defined twice |
| `version` | missing; `version = 2` on a binary that reads version 1 |
| Every key and table is known | `cooldwon = "7d"` |
| Types and allowed values | `cooldown = 3`; `mode = "auto"` in `[cache]`; an upstream that is not an `https` URL |
| Keys fit together | a mirror without `upstream`; a cooldown on an OCI mirror; a TLS certificate without its private key |
| Secret references | a plain value where a reference is required; an unset environment variable |

Each finding is one line: the file, the line, what is wrong, and what to do.

```text
mirror.toml:1: unsupported config version 2. This mirror reads version 1. Use a file with version = 1.
mirror.toml:14: unknown key `cooldwon` in [policy]. Fix the key and start again.
mirror.toml:27: mirrors.docker-hub.policy.cooldown: the package type oci has no cooldown. Remove the key.
mirror.toml:33: oidc.client_secret must be a reference (file: or env:). Move the value to a file and name the file.
```

The last message does not repeat the value: a pasted password must not reach the terminal or the log.

## Version and unknown keys

- `version = 1` is required. The number is an integer and changes only when a file that was valid stops being valid.
- An unknown version stops the start. A newer file can hold rules that this binary cannot apply.
- Within version 1, keys are only added, each with a default that keeps the behavior. Removing or renaming a key, or
  changing what it means, needs version 2. mirror never rewrites the file.
- An unknown key stops the start, and the message names the key and the line. A misspelled `cooldown` or `deny` would
  otherwise leave the default in force while the operator believes the stricter rule applies.

## Secrets

Proposal. A key of the type "secret reference" accepts one of two forms and nothing else:

| Form | The secret is | Refused when |
|---|---|---|
| `"file:<absolute path>"` | the content of the file, without one line break at the end | the path is relative; the file is missing, empty, or not a regular file; on Linux and macOS, group or others can read it |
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
```

- Secret references in version 1: `mirrors.<name>.upstream_secret` and `oidc.client_secret`.
- An upstream URL with a user or a password in it is refused for the same reason.
- mirror resolves a reference at start and keeps the secret in memory. It never writes it to the database, the log,
  an API response, or the output of a command.
- The database key and TLS private keys are files named by path (`database.key_file`, `tls_key_file`), under the same
  permission rule.
- A secret that an admin enters in the web UI, for a key the file does not set, is stored in the database and
  encrypted per field ([decision 0003](../decisions/0003-sqlite-encrypted-store.md)).
- The permission check on Windows is defined with the installer
  ([decision 0009](../decisions/0009-installer-subcommand.md)).

## Commands

Every command reads the same file as `mirror serve`, from `--config` or `MIRROR_CONFIG`. Results go to stdout and
messages to stderr. The role and scope names are defined in `docs/concepts/05-roles-and-auth.md`.

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | the config is invalid, or the command could not do what was asked; stderr has the reason |
| 2 | wrong usage: unknown command or flag, or a missing argument (the code the Go [`flag`](https://pkg.go.dev/flag#ErrorHandling) package uses) |

| Command | Does | Prints | Never prints |
|---|---|---|---|
| `mirror config init [--output <path>]` | Writes the commented default file with mode 0600. Without `--output` it writes to stdout. Exit 1 if the path exists; it never overwrites. | the path it wrote | a secret or a value of this machine; the file is the same everywhere |
| `mirror config check [--skip-secrets]` | Runs every check of the start, including reading the secret references. Opens no port and no database, and contacts no upstream. `--skip-secrets` checks only the form of the references, for a machine that does not hold the secrets. | `ok: <path>, version 1, <n> mirrors`, or the findings; expired exemptions as warnings, which keep exit code 0 | a secret, also not in a finding |
| `mirror config show` | Prints the effective value of every setting from the file, the database, and the defaults. | one line per key: `<key> = <value>  # default`, `# file`, or `# database` | a secret: it prints the reference, or `(set in the database)`; no user, token, or key file content |
| `mirror token create --name <name> [--scope <scope>]... [--expires <duration>]` | Creates a token. Without `--scope` the token can only fetch packages. | the token on stdout and nothing else there; its ID and expiry on stderr | the token a second time: no command, log, or API shows it again |
| `mirror token list` | Lists the tokens. | ID, name, scopes, created, expires, last used | a token or its hash |
| `mirror token revoke <id>` | Revokes a token at once. Exit 1 if the ID is unknown. | `revoked <id>` | |
| `mirror user add <name> --role <role>` | Creates a user. Asks for the password twice on the terminal without echo, or reads it from stdin with `--password-stdin`. Exit 1 if the name exists. | `added <name>` | the password; no flag takes one, because the process list and the shell history would show it |
| `mirror user list` | Lists the users. | name, role, state, kind of login, last login | a password hash |
| `mirror user set-role <name> <role>`, `set-password <name>`, `disable <name>`, `enable <name>`, `remove <name>` | Changes one user. Exit 1 if the name is unknown. | one line that says what changed | the password |

Every `mirror token` and `mirror user` command that changes something writes an audit log entry. The actor is the
operating system user that ran the command.

## Open decisions

### File format

| | TOML | JSON |
|---|---|---|
| Comments | yes: `#` to the end of the line ([TOML 1.1.0](https://toml.io/en/v1.1.0#comment)) | none in the grammar ([RFC 8259](https://www.rfc-editor.org/rfc/rfc8259)); `mirror config init` could not write a commented file |
| Parser | a third-party module; the Go 1.27 standard library has no TOML parser | [`encoding/json`](https://pkg.go.dev/encoding/json) from the standard library |
| A key defined twice | invalid by the [specification](https://toml.io/en/v1.1.0#keys) | RFC 8259 says names "SHOULD be unique"; `encoding/json` takes the later one without an error, so mirror needs a check of its own |
| Unknown key | both modules below report it | `Decoder.DisallowUnknownFields`; the error has no position |
| Line in a message | from the module | syntax errors carry a byte offset; mirror computes the line |
| Cost | an accepted issue, a hash pin, a row in [licenses.md](../contribute/licenses.md), and a decision record ([decision 0001](../decisions/0001-go-static-binary-few-dependencies.md)) | none |

The other formats with comments in the Go standard library are `encoding/xml` and comment lines in `encoding/csv`.
`encoding/json/v2`, which rejects a key defined twice, needs `GOEXPERIMENT=jsonv2` in Go 1.27.5.

TOML modules, read from their sources on 2026-12-18:

| Module | Version | License | Requires | Lines of Go without tests | Unknown key |
|---|---|---|---|---|---|
| [`github.com/BurntSushi/toml`](https://github.com/BurntSushi/toml) | v1.6.0 (2025-12-18) | MIT | no other module | about 5,600 | `MetaData.Undecoded` lists the keys, without a line |
| [`github.com/pelletier/go-toml/v2`](https://github.com/pelletier/go-toml) | v2.4.3 (2026-07-05) | MIT | no other module | about 8,700 | `Decoder.DisallowUnknownFields` gives line and column for each key |

Both state support for TOML 1.1.0, report the line of a syntax error, and do not import `unsafe`.

Recommendation: TOML, because the default file explains every setting in comments and the specification rejects a key
that is defined twice. The key names and types in the reference hold for either format.

### Others

| Decision | Options | Trade-off | Recommendation |
|---|---|---|---|
| The database holds a value and the file starts to set the same key | keep the database value unused, or delete it at start with an audit log entry | a kept value comes back when the key leaves the file, possibly weaker than the default; a deleted value is lost when the key was added by mistake | delete it, so that removing a key from the file always leads to the default |
| How `mirror user`, `mirror token`, and `mirror config show` reach the database | open it in the command's own process, or call the admin API | the own process works with the admin port closed and needs read access to the database key; the API needs a token, which the first `mirror token create` cannot have | the own process, limited to the operating system user that owns the key file |
| Reading the audit log, the blocked versions, and the cache use without the web UI | the admin API only, or read commands that are not in the list above | with `web.enabled` and `api.enabled` off there is no way to see who pulled a version | add read commands in a separate issue |
| A setting or list entry in the database, with the web UI and the admin API off | a start setting that makes mirror ignore every setting in the database (users and tokens stay), or a command that removes one | without either, an exemption or a mirror that was once added in the UI stays in force and only `mirror config show` reveals it | the start setting: the file is then the whole truth |
| Port numbers | any two free ports | `repository.port` and `admin.port` have no default until the decision; on Linux a port below 1024 needs an extra right to bind ([ip(7)](https://man7.org/linux/man-pages/man7/ip.7.html)) | two fixed ports above 1023 |
| OIDC library; encryption of cached files | not part of this document | the `[oidc]` keys hold for either OIDC option; cache encryption has no key in version 1 | none here |

## Web UI actions and their equivalents

Actions that change something. A screen may add an action only together with a row here.

| Action in the web UI | Config key or command |
|---|---|
| Create the first admin in the setup wizard | `mirror user add <name> --role <role>` |
| Add, change, or remove a mirror | `[mirrors.<name>]` with `type`, `upstream`, `upstream_auth`, `upstream_user`, `upstream_secret` |
| Set the cooldown globally, for a package type, a mirror, or a package | `policy.cooldown` at that level |
| Turn the dry run of a policy on or off | `policy.dry_run` at that level |
| Flag or block npm install scripts | `policy.install_scripts` |
| Allow or deny a package or a version, also during an incident | `policy.allow` and `policy.deny` under `[types.<type>]` or `[mirrors.<name>]` |
| Grant, shorten, or revoke an exemption | `[[exemptions]]`; the review of the file change is the approval |
| Remove a mirror, an entry, or a value that was added in the web UI | the admin API; without it see [Open decisions](#others) |
| Declare a private namespace | `types.<type>.private_namespaces` |
| Change the cache limits, globally, for a package type, or for a mirror | `[cache]`, `[types.<type>.cache]`, `[mirrors.<name>.cache]` |
| Pin a package or a version in the cache, or remove the pin | `[[pins]]` |
| Set up OIDC login and map its groups to roles | `[oidc]`, `[oidc.role_map]`, `admin.public_url` |
| Add a user, change a role, set a password, disable, enable, or remove a user | `mirror user ...` |
| Create, list, or revoke a token | `mirror token ...` |
| See every setting and where it comes from | `mirror config show` |

A change in the file needs `mirror config check` and a restart. Views that change nothing (dashboard, package
details, blocked versions, audit log, cache use, client setup) are in the admin API (`docs/concepts/08-api.md`); for the
command line see [Open decisions](#others).
