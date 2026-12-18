# User flows

The six things people do with mirror, each as numbered steps with the screens and commands involved. This is the
planned design; the binary only prints its version today.

| Flow | Actor |
|---|---|
| [1. First start and setup](#1-first-start-and-setup) | operator |
| [2. Add an upstream as a mirror](#2-add-an-upstream-as-a-mirror) | admin |
| [3. Connect a client](#3-connect-a-client) | developer, or admin for a pipeline |
| [4. A version is blocked](#4-a-version-is-blocked) | developer asks, security admin decides |
| [5. Incident response](#5-incident-response) | security admin |
| [6. Headless operation](#6-headless-operation) | operator |

- Screens are named by their planned file in `docs/screens/`, commands by the planned command line.
- The roles are reader, developer, security admin, and admin. `docs/concepts/05-roles-and-auth.md` defines their
  rights. A flow names the lowest role that may do a step.
- The operator is the person with a shell on the host that runs mirror. Operator is no role in mirror.
- Every step that changes something writes an entry to the audit log.
- Every step on a screen can also be done in the config file, on the command line, or through the admin API under
  `/api/v1` ([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)).

## 1. First start and setup

- Actor: operator, who becomes the first admin.
- Precondition: mirror is installed and no database exists.
- Screens: `setup-wizard`, `login`, `dashboard`.
- Commands: `mirror user ...` creates the first admin without the web UI ([flow 6](#6-headless-operation)).

1. The operator starts mirror. No config file is needed: the built-in defaults apply
   (`docs/concepts/03-security-defaults.md` lists them).
2. mirror creates the encrypted database and its key file, then opens the repository port and the admin port. The
   admin port listens on loopback only.
3. No user exists, so mirror is in setup mode: every page on the admin port leads to `setup-wizard`. The repository
   port answers every package request with 401, because no token exists.
4. The operator opens the admin port in a browser on the host, or through an SSH tunnel from another machine.
5. `setup-wizard`, step 1: name and password of the first admin. Whether the wizard asks for a setup code first
   depends on an [open decision](#open-decisions).
6. `setup-wizard`, step 2: the security defaults that are on, read only: login required, cooldown 3 days, block
   without a publish time, admin port on loopback. There is nothing to choose. Later changes are made on
   `security-defaults`.
7. `setup-wizard`, step 3, optional: add the first mirror ([flow 2](#2-add-an-upstream-as-a-mirror)).
8. The wizard ends on `login`. After the login the admin sees `dashboard`. Setup mode ends when the first admin
   exists.

| What can go wrong | Result |
|---|---|
| The config file has an error | mirror does not start and prints the line and the reason |
| A database exists and its key file is missing or unreadable | mirror does not start; it never creates a new key for an existing database |
| One of the two ports is in use | mirror does not start; it never runs with one port |
| The browser runs on another machine | no connection; binding the admin port to another address is an explicit setting ([decision 0004](../decisions/0004-two-ports.md)) |
| The password breaks a rule of `docs/concepts/05-roles-and-auth.md` | the wizard names the rule and creates no account |
| The wizard is closed before step 1 is saved | no account exists and setup mode stays |
| Another account on the host opens the wizard first | depends on the open decision about the setup code |

## 2. Add an upstream as a mirror

- Actor: admin.
- Precondition: logged in on the admin port.
- Screens: `mirrors-list`, `mirror-add`, `mirror-detail`.
- Commands: `mirror config check`, when the mirror is an entry in the config file ([flow 6](#6-headless-operation)).

1. `mirrors-list`: "Add mirror" opens `mirror-add`.
2. Package type, for example npm.
3. Name, for example `npmjs`. The form shows the path that clients will use: `/npm/npmjs/` on the repository port.
4. Upstream URL, for example `https://registry.npmjs.org`. A credential is entered only when the upstream needs one.
   It is stored as a secret and never shown again.
5. Policy: inherit, or override single values. The form shows each effective value and where it comes from, for
   example "cooldown 3 days, from package type npm". OCI and Linux distribution types have no cooldown field
   ([decision 0005](../decisions/0005-default-cooldown.md)). A new policy can start as a dry run.
6. Save. mirror checks the input, sends one test request to the upstream through the SSRF-safe client, and stores
   the mirror.
7. `mirror-detail` shows the mirror, its policy, and a link to `client-setup` ([flow 3](#3-connect-a-client)).

| What can go wrong | Result |
|---|---|
| The upstream URL starts with `http://` | rejected: upstreams are HTTPS only |
| The upstream host resolves to a loopback, private, or link-local address | rejected; the same check runs again on every request and every redirect |
| The name is taken for this package type, or is not a valid path segment | rejected; nothing is saved |
| The test request fails: timeout, TLS error, or an answer that is not the protocol of the package type | nothing is saved; the form names the reason and shows no raw upstream response |
| The mirror is defined in the config file | shown read only on `mirror-detail`, marked "from config file" |

## 3. Connect a client

- Actor: developer for their own machine, admin for a pipeline.
- Precondition: a mirror exists and the actor can log in.
- Screens: `login`, `client-setup`, `tokens`.
- Commands: `mirror token ...`.

1. `client-setup`: choose the mirror. The page shows the snippet for its package type, with the address under which
   clients reach the repository port.
2. `tokens`: create a token with a name, for example `ci-build`, and an expiry date. The token is read only and
   valid on the repository port. It is shown once.
3. Put the snippet and the token on the client.
4. Run an install. The row of the token on `tokens` shows its last use.

The examples use three mirrors named `npmjs`, `pypi-org`, and `golang`.

npm reads `.npmrc` and replaces `${MIRROR_TOKEN}` from the environment, so the token is not in the file
([npm docs](https://docs.npmjs.com/cli/v11/configuring-npm/npmrc#auth-related-configuration)):

```ini
registry=https://mirror.example.org/npm/npmjs/
//mirror.example.org/npm/npmjs/:_authToken=${MIRROR_TOKEN}
```

pip reads `pip.conf`, or `pip.ini` on Windows ([pip docs](https://pip.pypa.io/en/stable/topics/configuration/)):

```ini
[global]
index-url = https://mirror.example.org/pypi/pypi-org/simple/
```

The `go` command reads `GOPROXY`:

```sh
go env -w GOPROXY=https://mirror.example.org/go/golang
```

pip and `go` take the token from `.netrc` in the home directory and send it as the password of HTTP basic
authentication ([pip docs](https://pip.pypa.io/en/stable/topics/authentication/#netrc-support),
[Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth)). The login name that mirror expects is
defined in `docs/concepts/05-roles-and-auth.md`; the example uses `token`.

```text
machine mirror.example.org
login token
password <token>
```

| What can go wrong | Result |
|---|---|
| The token is missing, wrong, expired, or revoked | 401 on every request; the answer does not say whether the package exists |
| The token was not copied while it was shown | it cannot be shown again; create a new one and revoke the old one |
| The client reaches the repository port over HTTP | `go` sends credentials only over HTTPS ([Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth)), so the request gets 401 |
| `GOPROXY` lists a second entry, such as `direct` | `go` asks the next entry after a 404 or 410 ([Go modules reference](https://go.dev/ref/mod#goproxy-protocol)) and can get a hidden version there; the snippet has one entry |
| The client keeps another index, such as `extra-index-url` in pip | those requests bypass mirror; blocking direct access to registries is a network setting of the operator |

## 4. A version is blocked

- Actor: a developer asks, a security admin decides.
- Precondition: the client is connected ([flow 3](#3-connect-a-client)) and the cooldown blocks the version.
- Screens: `blocked-page`, `login`, `package-detail`, `exemptions`.
- Commands: `mirror config check`, when the exemption is an entry in the config file.

Example: `requests` 2.32.4 was uploaded to PyPI on 2025-06-09 at 16:43 UTC
([PyPI](https://pypi.org/pypi/requests/2.32.4/json)) and fixes CVE-2024-47081
([advisory](https://github.com/advisories/GHSA-9hjg-9r4m-mvj7)). With a cooldown of 3 days, the mirror `pypi-org`
serves it from 2025-06-12 at 16:43 UTC.

1. On 2025-06-11 a developer runs `pip install requests==2.32.4`. The install fails: the version is not in the index
   that mirror serves, and a request for one of its files gets an error. `docs/concepts/04-policy-model.md` defines
   what each client sees.
2. The error for a file request names the reason and the date:

   ```text
   blocked PyPI package requests 2.32.4: it was published 2 days ago and the cooldown is 3 days.
   Retry after 2025-06-12 16:43 UTC, or ask for an exemption: <link to blocked-page>
   ```

   When the client does not print this text, the developer looks the version up on `package-detail`.
3. `blocked-page`, after `login`, shows "blocked: too new, 2 of 3 days", the publish time, and the time the block
   ends. Waiting until then needs no action.
4. The developer chooses "Ask for an exemption" and gives a reason, here "fixes CVE-2024-47081". This creates an
   exemption request: a recorded ask that lets nothing through. The version stays blocked.
5. A security admin opens `exemptions`, which lists open requests first. `package-detail` shows the publish time, the
   files with their hashes, and the feed result of the version.
6. The security admin approves with an expiry date, or rejects with a reason. The form proposes the end of the
   cooldown as the expiry date. The exemption covers exactly `requests` 2.32.4 in the mirror `pypi-org`. Its owner is
   the developer who asked.
7. The developer runs the install again. mirror serves the files after the hash check. The audit log names the
   exemption with every pull.
8. When the exemption expires, the normal rules apply again.

| What can go wrong | Result |
|---|---|
| The block has another reason: a deny entry, the malware feed, or a hash that differs from the hash record | no exemption is offered, because these checks come before exemptions; a changed hash has no override in the web UI |
| The version has no publish time | blocked with that reason; `docs/concepts/04-policy-model.md` defines whether an exemption can lift it |
| The request names a range or a tag, such as `2.32.*` or `latest` | rejected: an exemption is for one exact version |
| The approval has no expiry date, or one in the past | rejected |
| The feed reports the version after the approval | blocked from the next request in spite of the exemption; cached files go to quarantine |
| Nobody decides | the version stays blocked; the request closes when the cooldown ends |
| The developer cannot reach the web UI | the error text has no link; an admin adds the exemption to the config file ([flow 6](#6-headless-operation)) |

## 5. Incident response

- Actor: security admin.
- Precondition: a report names a version as malicious. The feed does not have to list it yet.
- Screens: `package-detail`, `quarantine-queue`, `audit-log`.
- Commands: `mirror config check`, when the deny entry is in the config file; see the
  [open decisions](#open-decisions).

Example: on 2026-03-31 `axios` 1.14.1 and 0.30.4 were published to npm with the malicious dependency
`plain-crypto-js` 4.2.1 and removed about 3 hours later
([post mortem of the axios project](https://github.com/axios/axios/issues/10636)).

1. Open `package-detail` for `axios`.
2. "Block": choose the versions 1.14.1 and 0.30.4, or the whole package, and give a reason. Saving adds a deny
   entry.
3. The deny entry applies from the next request, without a restart. The versions leave the version lists, a request
   for one of their files gets an error with the reason, and exemptions for them stop working. Files in the cache
   go to quarantine and appear in `quarantine-queue`.
4. `audit-log`, filtered by package and version, answers who pulled it: time, token, owner of the token, client
   address, and result (served or blocked). With the default cooldown these two versions were never served. The
   blocked rows show which machines asked for them.
5. Repeat steps 1 to 4 for every package the report names as a dependency, here `plain-crypto-js`.
6. Cleaning the machines that got a file happens outside mirror. The deny entry stays until a security admin removes
   it.

| What can go wrong | Result |
|---|---|
| mirror has never seen the package | the block form takes package type, name, and version typed by hand; the deny entry applies to the first request |
| A version was served before the block | mirror cannot take it back from a client; the audit log lists every token that pulled it |
| Several mirrors of the package type serve the package | a deny entry on the package type covers all of them (`docs/concepts/04-policy-model.md` defines the levels) |
| The deny list comes from the config file | `docs/concepts/07-configuration.md` defines whether the web UI can add entries to a list from the file |
| The web UI is off | the deny entry goes into the config file and the audit log is read through the admin API; with both off, see the open decisions |

## 6. Headless operation

- Actor: operator.
- Precondition: mirror is installed and the operator has a shell on the host.
- Screens: none.
- Commands: `mirror config init`, `mirror config check`, `mirror config show`, `mirror user ...`, `mirror token ...`.

1. `mirror config init` writes a commented config file with the built-in defaults.
2. Edit the file: set `web.enabled` to false, then add mirrors, policies, allow and deny entries, and exemptions. A
   secret is written as a reference to a file or an environment variable. The file format is an open decision, so no
   syntax is shown here; `docs/concepts/07-configuration.md` has the file.
3. `mirror config check` reads the file and starts nothing. It exits with 0, or prints the line and the reason and
   exits with another code.
4. `mirror token ...` creates the tokens for clients; each is printed once. When the admin API stays on,
   `mirror user ...` creates the first admin.
5. Start mirror. With `web.enabled` false the routes of the web UI are not registered. With the admin API off as
   well, the admin port stays closed.
6. `mirror config show` prints the effective values and where each comes from, without secrets.
7. Connect a client with the snippets of [flow 3](#3-connect-a-client) and run an install.
8. To change a setting later: edit the file, run `mirror config check`, and apply it as
   `docs/concepts/07-configuration.md` defines.

| What can go wrong | Result |
|---|---|
| The file has an unknown key such as `cooldwon`, or a value of the wrong type | the check fails and mirror does not start; both print the line and the reason |
| `version` is missing or not known to this binary | the same |
| A secret reference points to a missing file or an unset environment variable | mirror does not start; it names the reference and never a value |
| An exemption in the file has no expiry date or names a version range | the check fails |
| `mirror config init` finds a config file | it writes nothing |
| The operator skips the check | the start runs the same check |
| A setting is in the file and was changed in the web UI before | the file wins; the web UI shows the setting read only |

## Flows, screens, and commands

| Flow | Screens | Screen issue | Commands |
|---|---|---|---|
| 1. First start and setup | `setup-wizard`, `login`, `dashboard` | [#19] | `mirror user ...` |
| 2. Add an upstream as a mirror | `mirrors-list`, `mirror-add`, `mirror-detail` | [#20] | `mirror config check` for the entry in the file |
| 3. Connect a client | `client-setup`, `tokens`, `login` | [#22], [#19] | `mirror token ...` |
| 4. A version is blocked | `blocked-page`, `exemptions`, `package-detail`, `login` | [#21], [#20], [#19] | `mirror config check` for the entry in the file |
| 5. Incident response | `package-detail`, `quarantine-queue`, `audit-log` | [#20], [#21], [#22] | `mirror config check` for the entry in the file |
| 6. Headless operation | none | none | `mirror config init`, `mirror config check`, `mirror config show`, `mirror user ...`, `mirror token ...` |

`security-defaults` appears in flow 1 as the place for later changes. `storage` and `users-roles` belong to no flow
here.

## Open decisions

The maintainer decides these. The flows hold for every option.

| Decision | Options and trade-offs | Recommendation |
|---|---|---|
| Where `blocked-page` is served (flow 4) | (a) Only on the admin port: [decision 0004](../decisions/0004-two-ports.md) stays as it is, and the link works only where the operator made the admin port reachable for developers. (b) Also as a read-only page on the repository port: every developer can open it, and the repository port then serves HTML and a login for people. | (a), with an error text that is complete without the link. |
| Setup code for the first admin (flow 1) | (a) mirror prints a one-time code at the first start and the wizard asks for it: another account on the host cannot take over the setup, at the cost of one more step. (b) Loopback alone protects the wizard: one step fewer, and the first local account to open the port becomes admin. | (a). |
| A security admin approves their own exemption request (flow 4) | (a) Allowed: works with one security admin. (b) A second person must decide: stronger, and an installation with one security admin can grant exemptions only in the config file. (c) A setting. | (c), with (b) as the default. |
| Incident response with the web UI and the admin API off (flow 5) | (a) No new command: a block goes into the config file, and reading the audit log needs the admin API. (b) New commands for the deny list and the audit log: decision 0007 asks that everything the web UI does works without it, and the planned command line has only `mirror config`, `mirror token`, and `mirror user`. | (b), at least a read-only command for the audit log. |
| Config file format (flow 6) | TOML holds the comments that `mirror config init` writes and needs one dependency. JSON is in the standard library and has no comments. | TOML; `docs/concepts/07-configuration.md` lists this decision. |
| Port numbers (flows 1 and 3) | The flows name no number. The snippets on `client-setup` carry the address the operator configured. | Decide in `docs/concepts/08-api.md`. |

[#19]: https://github.com/tobias-nawa/mirror/issues/19
[#20]: https://github.com/tobias-nawa/mirror/issues/20
[#21]: https://github.com/tobias-nawa/mirror/issues/21
[#22]: https://github.com/tobias-nawa/mirror/issues/22
