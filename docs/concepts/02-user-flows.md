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
- The user web UI is on the user port and the admin web UI is on the admin port
  ([decision 0015](../decisions/0015-three-ports.md)). The admin web UI also has every page of the user web UI. A
  step names the web UI it happens on.
- A block or an error carries a reason code and a message as `docs/concepts/04-policy-model.md` defines them. A
  setting is named by its key in `docs/use/config-reference.md`.
- Every step that changes something writes an entry to the audit log.
- The flows describe one node. A single node is a cluster of one; [cluster mode](10-cluster-mode.md) holds what
  several nodes change.
- Every step on a screen can also be done in the config file, on the command line, or through the API of the same
  port ([decision 0007](../decisions/0007-config-file-equal-to-web-ui.md)).

## 1. First start and setup

- Actor: operator, who becomes the first admin.
- Precondition: mirror is installed and no database exists.
- Screens: `setup-wizard`, `login`, `dashboard`, all on the admin web UI.
- Commands: `mirror serve`. Without the admin web UI, `mirror user add <name> --role admin` creates the first admin
  ([flow 6](#6-headless-operation)).

1. The operator runs `mirror serve`. No config file is needed: the built-in defaults apply
   (`docs/concepts/03-security-defaults.md` lists them). The defaults contain no mirror.
2. mirror creates the encrypted database, its key file, the file with the setup code, and its own CA with a server
   certificate. Then it opens the repository port (6477), the user port (5477), and the admin port (4477), each
   with TLS ([decision 0019](../decisions/0019-tls-on-by-default.md)). The numbers are defaults
   ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)); the cluster port and the metrics port stay
   closed. Without a config file each open port listens on loopback; an address for other machines is set in the
   config file ([flow 6](#6-headless-operation)). mirror prints the address of the admin port, where the setup code
   is, and the fingerprint of the CA certificate.
3. No user exists, so mirror is in setup mode: every page on the admin port leads to `setup-wizard`. The repository
   port answers every package request with 401, because no token exists, and nobody can log in on the user port.
4. The operator reads the setup code from its file on the host and opens `https://localhost:4477/` in a browser on
   the host, or through an SSH tunnel from another machine. The browser warns once, because it does not know the CA.
   The operator compares the fingerprint the browser shows with the printed one and goes on only when they are
   equal. This page and every other page of the two web UIs exist in English and German; the language follows the
   browser, and a user can choose the other one ([decision 0028](../decisions/0028-web-ui-languages.md)).
5. `setup-wizard`, step 1: the setup code, then name and password of the first admin, a local account.
6. `setup-wizard`, step 2, read only: the address, port, and TLS mode of each port (`<port>.tls`), and the names in
   the server certificate (`tls.names`), each with its source, `default` or the config file. These are start
   settings and live in the config file only
   ([configuration](07-configuration.md#where-a-setting-lives)); the wizard does not change them.
7. `setup-wizard`, step 3: the security defaults that are on, read only: login required, cooldown 3 days, block
   without a publish time, every port on loopback. There is nothing to choose. A security admin changes them later on
   `security-defaults`.
8. `setup-wizard`, step 4, optional: add the first mirror ([flow 2](#2-add-an-upstream-as-a-mirror)).
9. `Finish`. The wizard stores nothing before this step. `Finish` checks the setup code again and runs one
   operation that creates the admin and, if step 4 has one, the first mirror. Setup mode ends, and mirror deletes
   the setup code. The wizard ends on `login`; after the login the admin sees `dashboard`.

| What can go wrong | Result |
|---|---|
| The config file has an error | mirror does not start and prints the line and the reason |
| A database exists and its key file is missing or unreadable | mirror does not start; it never creates a new key for an existing database |
| One of the ports is in use | mirror does not start; it never runs without a port that is turned on |
| The browser runs on another machine | no connection: the admin port is on loopback until the operator sets another address for it |
| The fingerprint in the browser differs from the printed one | the browser is not connected to this mirror; the operator stops and does not enter the setup code |
| The setup code is wrong | the wizard creates no account; the next try waits as after a failed login ([local accounts](05-roles-and-auth.md#local-accounts)) |
| Another account on the host opens the wizard first | it cannot read the file with the setup code, so it creates no account |
| The password breaks a rule of `docs/concepts/05-roles-and-auth.md` | the wizard names the rule and creates no account |

## 2. Add an upstream as a mirror

- Actor: admin.
- Precondition: logged in on the admin web UI.
- Screens: `mirrors-list`, `mirror-add`, `mirror-detail`, on the admin web UI.
- Commands: `mirror config check`, when the mirror is an entry in the config file ([flow 6](#6-headless-operation)).

1. `mirrors-list`: "Add mirror" opens `mirror-add`.
2. Package type, for example npm.
3. Name, for example `npmjs`. The form shows the path that clients will use: `/npm/npmjs/` on the repository port.
4. Upstream URL, for example `https://registry.npmjs.org`. The form has no field for a credential: credentials are
   set in the config file, and the files of such upstreams are stored encrypted
   ([decision 0026](../decisions/0026-encrypt-blobs-from-private-upstreams.md)).
5. Policy: inherit, or override single values. The form shows each effective value and where it comes from, for
   example "cooldown 3 days, from the global level". A value that relaxes the policy, such as a shorter cooldown,
   needs a reason ([decision 0017](../decisions/0017-operators-set-their-policy.md)). OCI and Linux distribution
   types have no cooldown field ([decision 0005](../decisions/0005-default-cooldown.md)). The mirror can start in dry
   run, which has an end time (`policy.dry_run_until`). A security admin can change the policy later on
   `mirror-detail`.
6. Save. mirror checks the input, sends one test request to the upstream through the SSRF-safe client, and stores
   the mirror.
7. `mirror-detail` shows the mirror, its policy, and a link to `client-setup` ([flow 3](#3-connect-a-client)).

| What can go wrong | Result |
|---|---|
| The upstream URL starts with `http://` | rejected. Plain HTTP has a setting, `mirrors.<name>.upstream_plain_http`, only for a host on a private address that an admin named ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) |
| The upstream host resolves to a loopback, private, or link-local address | rejected, unless an admin named this exact host in `mirrors.<name>.upstream_private_host` (the same decision); the check runs again on every request and every redirect |
| The name is taken by another mirror of any package type, or is not a valid path segment | rejected; nothing is saved. Mirror names are unique among all mirrors |
| The test request fails: timeout, TLS error, or an answer that is not the protocol of the package type | nothing is saved; the form names the reason (`upstream-unavailable` for a timeout or a TLS error) and shows no raw upstream response |
| The mirror is defined in the config file | its keys from the file are read only on `mirror-detail`, marked "from the config file" |

## 3. Connect a client

- Actor: developer for their own machine, admin for a pipeline.
- Precondition: a mirror exists. A client on another machine needs the repository port on an address it can reach
  and a name for it that is in the server certificate.
- Screens: `login`, `client-setup`, `tokens`. A developer uses the user web UI, an admin the admin web UI.
- Commands: `mirror token create --kind pull --name <name>`.

1. `client-setup`, open to every role: choose the mirror. The page shows the snippet for its package type, with the
   address under which clients reach the repository port. It offers the CA certificate as a file and, per client,
   the setting that makes the client trust it. No snippet turns verification off.
2. `tokens`: a developer creates a personal pull token on the user web UI. An admin creates a machine pull token on
   the admin web UI, with a name such as `ci-build`. A pull token is read only, works on the repository port only,
   and expires after 90 days unless another date is set. It is shown once.
3. Put the snippet and the token on the client.
4. Run an install. The row of the token on `tokens` shows its last use.

The examples use three mirrors named `npmjs`, `pypi-org`, and `golang`.

npm reads `.npmrc` and replaces `${MIRROR_TOKEN}` from the environment, so the token is not in the file
([npm docs](https://docs.npmjs.com/cli/v11/configuring-npm/npmrc#auth-related-configuration)):

```ini
registry=https://mirror.example.org:6477/npm/npmjs/
//mirror.example.org:6477/npm/npmjs/:_authToken=${MIRROR_TOKEN}
```

pip reads `pip.conf`, or `pip.ini` on Windows ([pip docs](https://pip.pypa.io/en/stable/topics/configuration/)):

```ini
[global]
index-url = https://mirror.example.org:6477/pypi/pypi-org/simple/
```

The `go` command reads `GOPROXY`:

```sh
go env -w GOPROXY=https://mirror.example.org:6477/go/golang
```

pip and `go` take the token from `.netrc` in the home directory and send it as the password of HTTP basic
authentication ([pip docs](https://pip.pypa.io/en/stable/topics/authentication/#netrc-support),
[Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth)). mirror does not check the user name; the
snippet writes `token`. pip looks the entry up by host name. The `go` command looks it up by host and port when the
URL has a port ([source](https://go.dev/src/cmd/go/internal/auth/auth.go), tested with Go 1.27.5), so the file has
both entries:

```text
machine mirror.example.org
login token
password <token>

machine mirror.example.org:6477
login token
password <token>
```

A mirror can allow pulls without a token, with `mirrors.<name>.pull_without_token`
([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)). For such a mirror `client-setup` shows
the settings without a token and says that the audit log records only the address of the client.

With the CA of mirror, the client also needs the CA certificate:

| Client | Trusts the CA certificate through |
|---|---|
| npm | `cafile=<path>` in `.npmrc` ([npm docs](https://docs.npmjs.com/cli/v11/using-npm/config#cafile)) |
| pip | `cert = <path>` under `[global]` in `pip.conf` ([pip docs](https://pip.pypa.io/en/stable/topics/https-certificates/#using-a-specific-certificate-store)) |
| `go` | the certificate store of the operating system; `SSL_CERT_FILE` names a file that replaces that store ([crypto/x509](https://pkg.go.dev/crypto/x509#SystemCertPool)) |

| What can go wrong | Result |
|---|---|
| The client does not trust the CA certificate | the client ends the connection before it sends the token; set the trust setting above and leave verification on |
| The client uses a name that is not in the server certificate | the client ends the connection; an admin adds the name to `tls.names`, and mirror issues a new server certificate |
| The token is missing, wrong, expired, or revoked, and the mirror requires one | 401 on every request; the answer does not say whether the package exists |
| The token was not copied while it was shown | it cannot be shown again; create a new one and revoke the old one |
| A `go` client uses a repository port in plain HTTP mode | `go` sends credentials only over HTTPS ([Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth)), so the request gets 401; choose another TLS mode for the port |
| `GOPROXY` lists a second entry, such as `direct` | `go` asks the next entry after a 404 or 410 ([Go modules reference](https://go.dev/ref/mod#goproxy-protocol)), so a module that mirror answers with `not-found` comes from a source that mirror neither checks nor records; the snippet has one entry |
| The client keeps another index, such as `extra-index-url` in pip | those requests bypass mirror; blocking direct access to registries is a network setting of the operator |

## 4. A version is blocked

- Actor: a developer asks, a security admin decides.
- Precondition: the client is connected ([flow 3](#3-connect-a-client)) and the cooldown blocks the version.
- Screens: `login`, `blocked-page`, and `package-detail` on the user web UI; `exemptions` on the user web UI for
  the request and on the admin web UI for the decision.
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

   When the public address of the user port (`user.public_url`) is set, the error also carries a link to the page
   of this version on the user web UI. Without that setting it has no link. Whether a client prints the text is
   decided per package type (`docs/concepts/04-policy-model.md`).
3. The developer opens `blocked-page` on the user web UI, through the link or `package-detail`, after `login`. It
   shows "blocked: too new, age 2 d 1 h, cooldown 3 d", the code `cooldown-active`, the publish time, and the time
   the block ends. Waiting until then needs no action.
4. The developer chooses "Ask for an exemption" and gives a reason, here "fixes CVE-2024-47081". This creates an
   exemption request: a recorded ask that lets nothing through. The version stays blocked. The developer sees the
   request and its state on `exemptions`.
5. A security admin opens `exemptions` on the admin web UI, which lists open requests first. `package-detail` shows
   the publish time, the files with their hashes, and the feed result of the version.
6. A security admin who is not the requester approves with an expiry time, or rejects with a reason. This works on
   the admin port only. The form proposes the end of the cooldown as the expiry. The exemption covers exactly
   `requests` 2.32.4 in the mirror `pypi-org`. Its owner is the developer who asked.
7. The developer runs the install again. For each file mirror verifies the hash, writes the audit log entry with the
   code `exemption`, and then sends the file.
8. When the exemption expires, the version is decided as if the exemption did not exist.

An exemption written in the config file skips steps 4 to 6: the review of the file change is the approval
(`docs/concepts/07-configuration.md`).

| What can go wrong | Result |
|---|---|
| The block has the code `private-namespace`, `deny-list`, `malware`, `feed-unavailable`, `hash-missing`, or `hash-mismatch` | no exemption is offered: an exemption lifts the publish time check and the cooldown, nothing else. A changed hash has no override in a web UI |
| The version has no publish time (`publish-time-missing`) | an exemption can be asked for and lifts the block; when it expires, the version is blocked again |
| The request names a range or a tag, such as `2.32.*` or `latest` | rejected: an exemption is for one exact version |
| The approval has no expiry time, or one in the past | rejected |
| The requester tries to approve the request | rejected. An installation with one person can turn on the approval of an own request for a security admin or an admin, with `policy.approve_own_request`; each such approval raises an alert ([decision 0029](../decisions/0029-settings-that-open-a-strict-default.md)) |
| The feed reports the version after the approval | blocked with `malware` from the next request in spite of the exemption; cached files go to quarantine |
| Nobody decides | the version stays blocked; the request closes when the cooldown ends |
| The user web UI is turned off | the error has no link; the developer asks outside mirror, and the operator writes the exemption into the config file ([flow 6](#6-headless-operation)) |

## 5. Incident response

- Actor: security admin.
- Precondition: a report names a version as malicious. The feed does not have to list it yet.
- Screens: `package-detail`, `audit-log`, `tokens`, `quarantine-queue`, on the admin web UI.
- Commands: `mirror config check`, when the deny entry is in the config file, and `mirror token revoke <id>`.

Example: on 2026-03-31 `axios` 1.14.1 and 0.30.4 were published to npm with the malicious dependency
`plain-crypto-js` 4.2.1 and removed about 3 hours later
([post mortem of the axios project](https://github.com/axios/axios/issues/10636)).

1. Open `package-detail` for `axios` on the admin web UI. The user web UI has the page without the block action.
2. "Block": choose the versions 1.14.1 and 0.30.4, or the whole package, and give the reason, which is required.
   Saving adds one deny entry per version (`policy.deny`). No second person is needed.
3. A deny entry applies from the next request, without a restart. The versions leave the version lists, and a request
   for one of their files gets the error `deny-list` with the reason of the entry. Exemptions and allow entries for
   them have no effect. Files in the cache are not served. When the feed lists a version, its files go to quarantine
   and appear in `quarantine-queue`. The deny entry stays until a security admin removes it.
   The release of one exact version that the feed reports (`policy.allow_malware_release`) is not part of this
   flow; `docs/concepts/04-policy-model.md` defines it.
4. `audit-log`, filtered by package and version, answers who pulled it: time, token, owner of the token, client
   address, and the decision with its reason code. With the default cooldown these two versions were never served.
   The rows with `cooldown-active` show which machines asked for them.
5. Repeat steps 1 to 4 for every package the report names as a dependency, here `plain-crypto-js`.
6. Where a machine got a file, its pull token is revoked on `tokens`: by its owner on the user web UI, or by an
   admin on the admin web UI. Cleaning the machine happens outside mirror.

| What can go wrong | Result |
|---|---|
| mirror has never seen the package | the block form takes package type, name, and version typed by hand; the deny entry applies to the first request |
| Several mirrors of the package type serve the package | a deny entry on the package type covers all of them; one on a mirror covers that mirror |
| The deny list has entries from the config file | they are read only in the admin web UI; the admin web UI adds entries of its own, and all of them apply |
| The admin web UI is off | the operator writes the deny entry into the config file, runs `mirror config check` and `mirror config reload`; the audit log is read through the admin API, or with `mirror audit export --package <name> --version <version>` on the host when the admin API is off as well |

## 6. Headless operation

- Actor: operator.
- Precondition: mirror is installed, and the operator has a shell on the host and may open the local socket.
- Screens: none.
- Commands: `mirror config init`, `mirror config check`, `mirror config show`, `mirror config reload`,
  `mirror user add`, `mirror token create`, `mirror serve`, `mirror update`, `mirror audit export`,
  `mirror session list`, `mirror session end`, `mirror alert list`, `mirror alert ack`,
  `mirror cache show`, `mirror blocked list`. `docs/concepts/07-configuration.md` has every command, flag, and key.

1. `mirror config init --output <path>` writes a commented config file with the built-in defaults. Every later
   command finds the file through `--config <path>` or the environment variable `MIRROR_CONFIG`.
2. Edit the file: turn off the user web UI and the admin web UI (`user.web_ui`, `admin.web_ui`), then add mirrors,
   policies, allow and deny entries, and exemptions. A secret is written as a reference to a file or an environment
   variable. The file is a strict subset of TOML ([decision 0020](../decisions/0020-config-file-format.md)); its
   syntax is not repeated here.
3. Set the names under which clients reach mirror (`tls.names`) and an address for every port that other machines
   reach (`<port>.addresses`). The CA that the first start creates may sign only for these names and the names below
   them ([decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md)). The port numbers 6477, 5477, and 4477 can be changed (`<port>.port`). TLS needs no
   setting: every port uses a certificate from the CA of mirror. The other modes are set per port (`<port>.tls`): a
   certificate and key of the operator, a reverse proxy in front of mirror that ends TLS, or plain HTTP. In plain
   HTTP mode tokens, passwords, and session cookies cross the network in clear text, and mirror logs a warning at
   every start and reload.
4. `mirror config check` reads the file and starts nothing. It exits with 0, or prints every finding with its line
   and exits with 1.
5. `mirror serve` starts mirror and prints the fingerprint of the CA certificate. The routes of a web UI that is
   turned off are not registered. A port with its web UI and its API both off is not opened. The repository port
   cannot be turned off.
6. `mirror token create --kind pull --name ci-build` prints a pull token for a client, once. When a web UI or an API
   stays on, `mirror user add <name> --role <role>` creates its users. Both reach the running mirror through the local
   socket ([Operate on the host](#operate-on-the-host)).
7. `mirror config show` prints the effective value of every setting and where it comes from, without secrets.
8. Give the clients the CA certificate. It is a file on the host; `docs/concepts/07-configuration.md` says where
   and names the command that prints its path and fingerprint. The CA key next to it never leaves the host.
9. Connect a client with the snippets and the trust settings of [flow 3](#3-connect-a-client) and run an install.
10. To change a setting later: edit the file, run `mirror config check`, then `mirror config reload`, which reaches
    the running mirror through the local socket. The reload checks the whole file first and writes the changed keys
    to the audit log. The few keys that need a restart are in `docs/concepts/07-configuration.md`.
11. mirror checks once a day for a new version and reports it in the log and as an alert. The operator installs it
    with `mirror update` ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)); issue
    [#105](https://github.com/tobias-nawa/mirror/issues/105) defines the steps.

| What can go wrong | Result |
|---|---|
| The file has an unknown key such as `cooldwon`, a value of the wrong type, or a `version` this binary does not know | the check fails and `mirror serve` does not start; both print the line and the reason |
| A secret is written as a plain value, or its reference points to a missing file or an unset environment variable | the same; the message names the key and never the value |
| An exemption in the file has no expiry time or names a version range | the check fails |
| An exemption in the file has expired | a warning; the exemption has no effect |
| `mirror config init` finds a file at the path | it writes nothing and exits with 1 |
| A command that needs the running mirror is run while mirror is stopped | the command says so and changes nothing; no command opens the database next to the server |
| The operator skips the check | `mirror serve` and the reload run the same check |
| The file is broken at a reload | nothing changes: the running settings stay in force, and the error names the line and the reason |
| A key is in the file and was changed in a web UI before | the file wins; the web UI shows the key read only |

## Operate on the host

- The commands of flow 6 and the terminal UI reach the running mirror through a local socket
  ([decision 0034](../decisions/0034-local-socket-for-commands.md)). Whoever may open the folder of the socket acts
  as an operator, and the audit log entry names the operating system user where the system reports it. A command
  that only reads or checks a file, such as `mirror config check`, works without a running mirror.
- The terminal UI shows what the operator of the machine needs: status, cluster, updates, database and backups,
  and certificates ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)). Every action in it is also a
  command. [Operation on the host](11-host-operation.md) holds the details.
- Alerts at night: mirror sends nothing itself. A monitoring system reads the status endpoint on the admin port
  and the metrics port, which is off by default
  ([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)).
  [Alerts and metrics](12-alerts-and-metrics.md) lists the alerts.
- Adding a node is defined in [cluster mode](10-cluster-mode.md#joining).

## Flows, screens, and commands

| Flow | Screens | Commands |
|---|---|---|
| 1. First start and setup | `setup-wizard`, `login`, `dashboard` | `mirror serve`, `mirror user add` |
| 2. Add an upstream as a mirror | `mirrors-list`, `mirror-add`, `mirror-detail` | `mirror config check` for the entry in the file |
| 3. Connect a client | `login`, `client-setup`, `tokens` | `mirror token create` |
| 4. A version is blocked | `login`, `blocked-page`, `package-detail`, `exemptions` | `mirror config check` for the entry in the file |
| 5. Incident response | `package-detail`, `audit-log`, `tokens`, `quarantine-queue` | `mirror config check` for the entry in the file, `mirror token revoke` |
| 6. Headless operation | none | `mirror config init`, `mirror config check`, `mirror config show`, `mirror config reload`, `mirror user add`, `mirror token create`, `mirror serve`, `mirror update` |

Each screen is planned as `docs/screens/<name>.md`. A screen on both web UIs shows on the user web UI only what a
reader or a developer may do.

| Screen | Web UI | On the user web UI |
|---|---|---|
| `setup-wizard`, `dashboard`, `mirror-add`, `quarantine-queue`, `security-defaults`, `storage`, `users-roles`, `audit-log` | admin | |
| `login`, `client-setup`, `blocked-page` | both | the same page |
| `mirrors-list`, `mirror-detail`, `package-detail` | both | read only: no change of a mirror or a policy, no block action |
| `exemptions` | both | one's own requests and their state; the decision is on the admin web UI |
| `tokens` | both | one's own tokens; machine tokens and the tokens of other users are on the admin web UI |

## Open decisions

No point is open. The names the CA may sign for are decided in
[decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md).
