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

- The terms are defined in `docs/concepts/01-overview.md`. Screens are named by their planned file in
  `docs/screens/`.
- The roles are reader, developer, security admin, and admin; files and commands write `reader`, `developer`,
  `security-admin`, and `admin`. `docs/concepts/05-roles-and-auth.md` defines their rights. Each role includes the
  rights of the one before it, and a flow names the lowest role that may do a step.
- A block or an error carries a reason code and a message as `docs/concepts/04-policy-model.md` defines them.
- Every step that changes something writes an entry to the audit log.
- Every step on a screen can also be done in the config file, on the command line, or through the admin API under
  `/api/v1` ([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)).

## 1. First start and setup

- Actor: operator, who becomes the first admin.
- Precondition: mirror is installed and no database exists.
- Screens: `setup-wizard`, `login`, `dashboard`.
- Commands: `mirror serve`. Without the web UI, `mirror user add <name> --role admin` creates the first admin
  ([flow 6](#6-headless-operation)).

1. The operator runs `mirror serve`. No config file is needed: the built-in defaults apply
   (`docs/concepts/03-security-defaults.md` lists them). The defaults contain no mirror.
2. mirror creates the encrypted database, its key file, and the file with the setup code. Then it opens the
   repository port and the admin port. The admin port listens on loopback only.
3. No user exists, so mirror is in setup mode: every page on the admin port leads to `setup-wizard`. The repository
   port answers every package request with 401, because no token exists.
4. The operator reads the setup code from its file on the host and opens the admin port in a browser on the host, or
   through an SSH tunnel from another machine.
5. `setup-wizard`, step 1: the setup code, then name and password of the first admin, a local account.
6. `setup-wizard`, step 2: the security defaults that are on, read only: login required, cooldown 3 days, block
   without a publish time, admin port on loopback. There is nothing to choose. A security admin changes them later on
   `security-defaults`.
7. `setup-wizard`, step 3, optional: add the first mirror ([flow 2](#2-add-an-upstream-as-a-mirror)).
8. The wizard ends on `login`. After the login the admin sees `dashboard`. Setup mode ends when the first admin
   exists; mirror deletes the setup code.

| What can go wrong | Result |
|---|---|
| The config file has an error | mirror does not start and prints the line and the reason |
| A database exists and its key file is missing or unreadable | mirror does not start; it never creates a new key for an existing database |
| One of the two ports is in use | mirror does not start; it never runs with one port |
| The browser runs on another machine | no connection; binding the admin port to another address is an explicit setting ([decision 0004](../decisions/0004-two-ports.md)) |
| The setup code is wrong | the wizard creates no account |
| Another account on the host opens the wizard first | it cannot read the file with the setup code, so it creates no account |
| The password breaks a rule of `docs/concepts/05-roles-and-auth.md` | the wizard names the rule and creates no account |
| The wizard is closed before step 1 is saved | no account exists and setup mode stays |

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
   example "cooldown 3 days, from the global level". OCI and Linux distribution types have no cooldown field
   ([decision 0005](../decisions/0005-default-cooldown.md)). The mirror can start in dry run. A security admin can
   change the policy later on `mirror-detail`.
6. Save. mirror checks the input, sends one test request to the upstream through the SSRF-safe client, and stores
   the mirror.
7. `mirror-detail` shows the mirror, its policy, and a link to `client-setup` ([flow 3](#3-connect-a-client)).

| What can go wrong | Result |
|---|---|
| The upstream URL starts with `http://` | rejected: upstreams are HTTPS only, unless open decision 3 of `docs/concepts/03-security-defaults.md` changes it |
| The upstream host resolves to a loopback, private, or link-local address | rejected, unless the same open decision changes it; the check runs again on every request and every redirect |
| The name is taken for this package type, or is not a valid path segment | rejected; nothing is saved |
| The test request fails: timeout, TLS error, or an answer that is not the protocol of the package type | nothing is saved; the form names the reason (`upstream-unavailable` for a timeout or a TLS error) and shows no raw upstream response |
| The mirror is defined in the config file | its keys from the file are read only on `mirror-detail`, marked "from the config file" |

## 3. Connect a client

- Actor: developer for their own machine, admin for a pipeline.
- Precondition: a mirror exists and the actor can log in to the web UI ([open decisions](#open-decisions)).
- Screens: `login`, `client-setup`, `tokens`.
- Commands: `mirror token create --name <name>`.

1. `client-setup`, open to every role: choose the mirror. The page shows the snippet for its package type, with the
   address under which clients reach the repository port.
2. `tokens`: a developer creates a personal pull token. An admin creates a machine pull token with a name, for
   example `ci-build`. A pull token is read only, works on the repository port only, and expires after 90 days unless
   another date is set. It is shown once.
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
[Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth)). mirror does not check the user name; the
snippet writes `token`.

```text
machine mirror.example.org
login token
password <token>
```

| What can go wrong | Result |
|---|---|
| The token is missing, wrong, expired, or revoked | 401 on every request; the answer does not say whether the package exists |
| The token was not copied while it was shown | it cannot be shown again; create a new one and revoke the old one |
| The client reaches the repository port over HTTP | `go` sends credentials only over HTTPS ([Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth)), so the request gets 401; TLS on the ports is open decision 2 of `docs/concepts/03-security-defaults.md` |
| `GOPROXY` lists a second entry, such as `direct` | `go` asks the next entry after a 404 or 410 ([Go modules reference](https://go.dev/ref/mod#goproxy-protocol)), so a module that mirror answers with `not-found` comes from a source that mirror neither checks nor records; the snippet has one entry |
| The client keeps another index, such as `extra-index-url` in pip | those requests bypass mirror; blocking direct access to registries is a network setting of the operator |

## 4. A version is blocked

- Actor: a developer asks, a security admin decides.
- Precondition: the client is connected ([flow 3](#3-connect-a-client)) and the cooldown blocks the version.
- Screens: `blocked-page`, `login`, `package-detail`, `exemptions`.
- Commands: `mirror config check`, when the exemption is an entry in the config file.

Example: the files of `requests` 2.32.4 were uploaded to PyPI on 2025-06-09 at 16:43 UTC
([PyPI](https://pypi.org/pypi/requests/2.32.4/json)). The version fixes CVE-2024-47081
([advisory](https://github.com/advisories/GHSA-9hjg-9r4m-mvj7)). With a cooldown of 3 days, the mirror `pypi-org`
serves its wheel from 2025-06-12T16:43:05Z.

1. On 2025-06-11 at 18:00 UTC a developer runs `pip install requests==2.32.4`. The install fails: the files of the
   version are not on the project page that mirror serves, and a request for one of them gets an error.
2. The error for a file request carries the reason code and the message:

   ```text
   blocked PyPI package requests 2.32.4 (cooldown-active): it was published 2 days ago and the cooldown is 3 days.
   Retry after 2025-06-12T16:43:05Z, or ask an admin for an exemption.
   ```

   Whether a client prints this text is decided per package type (`docs/concepts/04-policy-model.md`).
3. A developer who can reach the web UI ([open decisions](#open-decisions)) opens `blocked-page` after `login`. It
   shows "blocked: too new, 2 of 3 days", the code `cooldown-active`, the publish time, and the time the block ends.
   `package-detail` shows the same for every version. Waiting until then needs no action.
4. The developer chooses "Ask for an exemption" and gives a reason, here "fixes CVE-2024-47081". This creates an
   exemption request: a recorded ask that lets nothing through. The version stays blocked.
5. A security admin opens `exemptions`, which lists open requests first. `package-detail` shows the publish time, the
   files with their hashes, and the feed result of the version.
6. A security admin who is not the requester approves with an expiry time, or rejects with a reason. The form
   proposes the end of the cooldown as the expiry. The exemption covers exactly `requests` 2.32.4 in the mirror
   `pypi-org`. Its owner is the developer who asked.
7. The developer runs the install again. For each file mirror verifies the hash, writes the audit log entry with the
   code `exemption`, and then sends the file.
8. When the exemption expires, the version is decided as if the exemption did not exist.

An exemption written in the config file skips steps 4 to 6: the review of the file change is the approval
(`docs/concepts/07-configuration.md`).

| What can go wrong | Result |
|---|---|
| The block has the code `private-namespace`, `deny-list`, `malware`, `feed-unavailable`, `hash-missing`, or `hash-mismatch` | no exemption is offered: an exemption lifts the publish time check and the cooldown, nothing else. A changed hash has no override in the web UI |
| The version has no publish time (`publish-time-missing`) | an exemption can be asked for and lifts the block; when it expires, the version is blocked again |
| The request names a range or a tag, such as `2.32.*` or `latest` | rejected: an exemption is for one exact version |
| The approval has no expiry time, or one in the past | rejected |
| The requester tries to approve the request | rejected; an installation with one person is open decision 4 of `docs/concepts/05-roles-and-auth.md` |
| The feed reports the version after the approval | blocked with `malware` from the next request in spite of the exemption; cached files go to quarantine |
| Nobody decides | the version stays blocked; the request closes when the cooldown ends |
| The developer cannot reach the web UI | the developer asks outside mirror, and the operator writes the exemption into the config file ([flow 6](#6-headless-operation)) |

## 5. Incident response

- Actor: security admin.
- Precondition: a report names a version as malicious. The feed does not have to list it yet.
- Screens: `package-detail`, `audit-log`, `tokens`, `quarantine-queue`.
- Commands: `mirror config check`, when the deny entry is in the config file, and `mirror token revoke <id>`.

Example: on 2026-03-31 `axios` 1.14.1 and 0.30.4 were published to npm with the malicious dependency
`plain-crypto-js` 4.2.1 and removed about 3 hours later
([post mortem of the axios project](https://github.com/axios/axios/issues/10636)).

1. Open `package-detail` for `axios`.
2. "Block": choose the versions 1.14.1 and 0.30.4, or the whole package, and give the reason, which is required.
   Saving adds one deny entry per version. No second person is needed.
3. A deny entry applies from the next request, without a restart. The versions leave the version lists, and a request
   for one of their files gets the error `deny-list` with the reason of the entry. Exemptions and allow entries for
   them have no effect. Files in the cache are not served. When the feed lists a version, its files go to quarantine
   and appear in `quarantine-queue`.
4. `audit-log`, filtered by package and version, answers who pulled it: time, token, owner of the token, client
   address, and the decision with its reason code. With the default cooldown these two versions were never served.
   The rows with `cooldown-active` show which machines asked for them.
5. Repeat steps 1 to 4 for every package the report names as a dependency, here `plain-crypto-js`.
6. Where a machine got a file, the owner of its pull token or an admin revokes the token on `tokens`. Cleaning the
   machine happens outside mirror.
7. The deny entry stays until a security admin removes it.

| What can go wrong | Result |
|---|---|
| mirror has never seen the package | the block form takes package type, name, and version typed by hand; the deny entry applies to the first request |
| A version was served before the block | mirror cannot take it back from a client; the audit log lists every token that pulled it |
| Several mirrors of the package type serve the package | a deny entry on the package type covers all of them; one on a mirror covers that mirror |
| The deny list has entries from the config file | they are read only in the web UI; the web UI adds entries of its own, and all of them apply |
| The web UI is off | the operator writes the deny entry into the config file, runs `mirror config check`, and restarts mirror; the audit log is read through the admin API. With both off, see the [open decisions](#open-decisions) |

## 6. Headless operation

- Actor: operator.
- Precondition: mirror is installed and the operator has a shell on the host.
- Screens: none.
- Commands: `mirror config init`, `mirror config check`, `mirror config show`, `mirror user add`,
  `mirror token create`, `mirror serve`. `docs/concepts/07-configuration.md` has every command and flag.

1. `mirror config init --output <path>` writes a commented config file with the built-in defaults. Every later
   command finds the file through `--config <path>` or the environment variable `MIRROR_CONFIG`.
2. Edit the file: set `web.enabled` to false, then add mirrors, policies, allow and deny entries, and exemptions. A
   secret is written as a reference to a file or an environment variable. The file format is an open decision, so no
   syntax is shown here.
3. `mirror config check` reads the file and starts nothing. It exits with 0, or prints every finding with its line
   and exits with 1.
4. `mirror token create --name ci-build` prints a pull token for a client, once. When the admin API stays on,
   `mirror user add <name> --role admin` creates the first admin.
5. `mirror serve` starts mirror. With `web.enabled` false the routes of the web UI are not registered. With the admin
   API off as well, the admin port is not opened.
6. `mirror config show` prints the effective value of every setting and where it comes from, without secrets.
7. Connect a client with the snippets of [flow 3](#3-connect-a-client) and run an install.
8. To change a setting later: edit the file, run `mirror config check`, and restart mirror. The file is read once,
   at the start.

| What can go wrong | Result |
|---|---|
| The file has an unknown key such as `cooldwon`, or a value of the wrong type | the check fails and `mirror serve` does not start; both print the line and the reason |
| `version` is missing or not known to this binary | the same |
| A secret is written as a plain value, or its reference points to a missing file or an unset environment variable | the same; the message names the key and never the value |
| An exemption in the file has no expiry time or names a version range | the check fails |
| An exemption in the file has expired | a warning; the exemption has no effect |
| `mirror config init` finds a file at the path | it writes nothing and exits with 1 |
| The operator skips the check | `mirror serve` runs the same check |
| A key is in the file and was changed in the web UI before | the file wins; the web UI shows the key read only |

## Flows, screens, and commands

| Flow | Screens, as planned files | Commands |
|---|---|---|
| 1. First start and setup | `docs/screens/setup-wizard.md`, `docs/screens/login.md`, `docs/screens/dashboard.md` | `mirror serve`, `mirror user add` |
| 2. Add an upstream as a mirror | `docs/screens/mirrors-list.md`, `docs/screens/mirror-add.md`, `docs/screens/mirror-detail.md` | `mirror config check` for the entry in the file |
| 3. Connect a client | `docs/screens/client-setup.md`, `docs/screens/tokens.md`, `docs/screens/login.md` | `mirror token create` |
| 4. A version is blocked | `docs/screens/blocked-page.md`, `docs/screens/package-detail.md`, `docs/screens/exemptions.md`, `docs/screens/login.md` | `mirror config check` for the entry in the file |
| 5. Incident response | `docs/screens/package-detail.md`, `docs/screens/audit-log.md`, `docs/screens/tokens.md`, `docs/screens/quarantine-queue.md` | `mirror config check` for the entry in the file, `mirror token revoke` |
| 6. Headless operation | none | `mirror config init`, `mirror config check`, `mirror config show`, `mirror user add`, `mirror token create`, `mirror serve` |

`docs/screens/security-defaults.md` appears in flow 1 as the place for later changes. `docs/screens/storage.md` and
`docs/screens/users-roles.md` belong to no flow here.

## Open decisions

The maintainer decides these. The flows hold for every option.

This document owns one decision: where a developer sees a block and asks for an exemption. The web UI is on the
admin port, which binds to loopback by default, and readers and developers need to reach it for flows 3 and 4. Until
this is decided, the client error carries no link.

| Option | Trade-off |
|---|---|
| a. The operator exposes the admin port to the machines of readers and developers | [Decision 0004](../decisions/0004-two-ports.md) stays as it is. Every route that changes settings is then reachable from those machines, behind the login. Where the operator does not expose the port, a developer sees only the client error and asks outside mirror. |
| b. A page that a pull token can read shows the block | A developer sees the reason without the admin port. It needs a decision of its own, because a page for people is then served outside the admin port, and asking for an exemption still needs a login. |

Recommendation: a, with a client error that is complete without a link, because it adds no route outside the admin
port.

Decisions that other documents own:

- A security admin approves their own request in an installation with one person: open decision 4 of
  `docs/concepts/05-roles-and-auth.md`.
- Commands for the deny list and the audit log with the web UI and the admin API off (flow 5), the config file
  format (flow 6), and the port numbers (flows 1 and 3): the open decisions of `docs/concepts/07-configuration.md`.
