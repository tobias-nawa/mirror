# setup-wizard

The four steps that create the first admin of a new installation. Planned design.

| | |
|---|---|
| Web UI | admin web UI, admin port 4477; in setup mode every path of the port leads here, and no other port has it |
| Role | none yet: whoever holds the setup code ([first start](../concepts/05-roles-and-auth.md#first-start)) |
| Flow | [1. First start and setup](../concepts/02-user-flows.md#1-first-start-and-setup), steps 4 to 9 |
| Path | `/setup` |
| Width | web screen, 100 columns at most |

The wizard stores nothing before `Finish`. `Finish` checks the setup code again and runs one operation: it creates the
admin and, if step 4 has one, the mirror. Then setup mode ends, mirror deletes the setup code, and the browser goes
to [login](login.md). See [open decision 2](#open-decisions).

## Step 1: admin

```text
mirror admin                                                                                 setup
----------------------------------------------------------------------------------------------------

  Setup      1 Admin  >  2 Network  >  3 Defaults  >  4 Mirror

  Setup code          [________________________________]
                      file: mirror-data/setup-code

  User name           [bob_____________________________]
  Password            [********************____________]   min 15 characters
  Password again      [********************____________]

                                                                                       [ Next ]
```

## Step 1 with errors

```text
  Setup      1 Admin  >  2 Network  >  3 Defaults  >  4 Mirror

  Setup code          [________________________________]
! Setup code          wrong
                      file: mirror-data/setup-code

  User name           [bob_____________________________]
  Password            [****************________________]   min 15 characters
! Password            on the list of common passwords
  Password again      [****************________________]

                                                                                       [ Next ]
```

## Step 2: network

The ports, addresses, and TLS modes are start settings of the node: they exist only in the config file
([where a setting lives](../concepts/07-configuration.md#where-a-setting-lives)). This step shows them. Without a
config file every value is the built-in default.

```text
  Setup      1 Admin  >  2 Network  >  3 Defaults  >  4 Mirror

  Port          Address       Port   TLS
  repository    127.0.0.1     6477   mirror-ca      default
  user          127.0.0.1     5477   mirror-ca      default
  admin         127.0.0.1     4477   mirror-ca      default

  Names in the server certificate   localhost, 127.0.0.1, ::1      default

  Change in    config file, then mirror config reload

                                                                            [ Back ]  [ Next ]
```

## Step 2 with a config file

```text
  Setup      1 Admin  >  2 Network  >  3 Defaults  >  4 Mirror

  Port          Address       Port   TLS
  repository    192.0.2.10    6477   mirror-ca      mirror.toml
! user          192.0.2.10    5477   off            mirror.toml
  admin         127.0.0.1     4477   mirror-ca      default

  Names in the server certificate   mirror.example.org, 192.0.2.10   mirror.toml

  Change in    mirror.toml, then mirror config reload

                                                                            [ Back ]  [ Next ]
```

## Step 3: defaults

```text
  Setup      1 Admin  >  2 Network  >  3 Defaults  >  4 Mirror

  Login                       required
  Token on repository port    required
  Cooldown                    3 days               default
  No publish time             blocked
  Changed hash                blocked
  Ports                       loopback             default
  TLS                         every port           default

  Change later    Security

                                                                            [ Back ]  [ Next ]
```

With `cooldown = "7d"` under `[policy]` in the file, the cooldown row reads `7 days   mirror.toml`.

## Step 4: first mirror

```text
  Setup      1 Admin  >  2 Network  >  3 Defaults  >  4 Mirror

  Type                [npm                          v]
  Name                [npm-main____________________]
  Path                /npm/npm-main/                     repository port 6477
  Upstream            [https://registry.npmjs.org/_________________________]

                                                                  [ Back ]  [ Skip ]  [ Finish ]
```

## Step 4 with an error

```text
  Setup      1 Admin  >  2 Network  >  3 Defaults  >  4 Mirror

  Type                [pypi                         v]
  Name                [pypi-html___________________]
  Path                /pypi/pypi-html/                   repository port 6477
  Upstream            [https://pypi.org/simple/____________________________]
! Upstream test       upstream-unavailable: no answer from pypi.org

                                                                  [ Back ]  [ Skip ]  [ Finish ]
```

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Step bar | the four steps; the current one is the `primary` color role | | a done step is a link back; nothing is lost |
| Setup code | an empty field, never a value | the file that mirror wrote at the first start | checked at `Next` and again at `Finish`; it works once |
| `file:` | the path of the file with the setup code, as mirror printed it at the start | the start of mirror | none; the operator reads the file on the host |
| User name, password, password again | the first admin, a local account | | checked by the rules of [local accounts](../concepts/05-roles-and-auth.md#local-accounts): length (`auth.password_min_length`), the list of common passwords, the user name |
| Port table | address, port, and TLS mode of each port; `default` or the file name | `<port>.addresses`, `<port>.port`, `<port>.tls` | read only |
| Names in the server certificate | the names under which clients reach mirror | `tls.names` | read only |
| Change in | where the values change | the path of the config file, or `config file` without one | none |
| `!` on a port row | a port in plain HTTP mode on an address that is not loopback; `danger` | `<port>.tls`, `<port>.addresses` | none |
| Defaults | the security defaults that are on | [security defaults](../concepts/03-security-defaults.md#defaults); `policy.cooldown` | read only; `Security` names the screen `security-defaults` |
| Type, name, path, upstream | the first mirror, as on [mirror-add](mirror-add.md) | | checked as on `mirror-add`, with the same test request at `Finish`; the policy is inherited |
| Skip | | | `Finish` without a mirror |
| Finish | | | one operation: the admin and the mirror, two audit log entries with the new admin as the actor; then `login` |

| State | What the screen shows |
|---|---|
| Normal | steps 1 to 4 above |
| Empty | the fields of step 1 are empty; step 2 shows only `default` |
| Error | a `!` line under the field; nothing is stored. The wrong setup code, a password rule, a name that is not a valid user name, a failed test request of step 4 |
| From the config file | step 2 and the cooldown of step 3 name `mirror.toml` |
| The setup code is used | after `Finish` in another browser, this browser shows `! Setup done` and a link to `login` at its next step |

## Text keys

| Key | English |
|---|---|
| `setup-wizard.badge` | setup |
| `setup-wizard.title` | Setup |
| `setup-wizard.step.admin` | Admin |
| `setup-wizard.step.network` | Network |
| `setup-wizard.step.defaults` | Defaults |
| `setup-wizard.step.mirror` | Mirror |
| `setup-wizard.code` | Setup code |
| `setup-wizard.code-file` | file: <path> |
| `setup-wizard.code-wrong` | wrong |
| `setup-wizard.user-name` | User name |
| `setup-wizard.password` | Password |
| `setup-wizard.password-again` | Password again |
| `setup-wizard.password-min` | min <count> characters |
| `setup-wizard.password-short` | <count> of <min> characters |
| `setup-wizard.password-common` | on the list of common passwords |
| `setup-wizard.password-name` | contains the user name |
| `setup-wizard.password-differs` | differs |
| `setup-wizard.port` | Port |
| `setup-wizard.address` | Address |
| `setup-wizard.port-number` | Port |
| `setup-wizard.tls` | TLS |
| `setup-wizard.port.repository` | repository |
| `setup-wizard.port.user` | user |
| `setup-wizard.port.admin` | admin |
| `setup-wizard.names` | Names in the server certificate |
| `setup-wizard.change-in` | Change in |
| `setup-wizard.change-in-value` | <file>, then mirror config reload |
| `setup-wizard.config-file` | config file |
| `setup-wizard.login` | Login |
| `setup-wizard.token` | Token on repository port |
| `setup-wizard.cooldown` | Cooldown |
| `setup-wizard.no-publish-time` | No publish time |
| `setup-wizard.changed-hash` | Changed hash |
| `setup-wizard.ports` | Ports |
| `setup-wizard.tls-all` | every port |
| `setup-wizard.required` | required |
| `setup-wizard.blocked` | blocked |
| `setup-wizard.loopback` | loopback |
| `setup-wizard.change-later` | Change later |
| `setup-wizard.upstream-test` | Upstream test |
| `setup-wizard.done` | Setup done |
| `setup-wizard.next` | Next |
| `setup-wizard.back` | Back |
| `setup-wizard.skip` | Skip |
| `setup-wizard.finish` | Finish |

The fields of step 4 use the keys of [mirror-add](mirror-add.md#text-keys).

## Open decisions

| Decision | Options | Trade-off | Recommendation |
|---|---|---|---|
| 1. Network and TLS in the wizard | (a) step 2 shows the start settings read only, as above; (b) the wizard chooses `tls.names` and `<port>.tls` and stores them in the database; (c) the wizard writes a config file | Flow 1, step 6, and the table of web UI actions in the configuration concept let the wizard choose them. The same concept keeps start settings in the file only. (a) keeps that rule and changes no port under the open browser; an address for other machines needs the file anyway. (b) makes the database a second place for start settings. (c) breaks the rule that only `mirror config init` writes the file | (a); flow 1 step 6 and the row of the actions table change with it |
| 2. When the admin is created | (a) at `Finish`, with the mirror, in one operation; (b) at step 1, with a session for steps 2 to 4 | Flow 1 ends the wizard on `login`, so steps 2 to 4 run without a session. (a) needs no session in setup mode and keeps the setup code valid until the end. (b) ends setup mode at step 1 and needs a session that no login created | (a) |
| 3. The setup code | its file, its length, and a limit on wrong codes | No concept names them. Another account on the host can reach the loopback port and guess | the file `setup-code` next to the database, 128 random bits, and the waits of failed logins of [local accounts](../concepts/05-roles-and-auth.md#local-accounts) |
