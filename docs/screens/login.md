# login

The login page of each web UI: a local account, OIDC, and on the admin port the break-glass admin.

| | |
|---|---|
| Web UI | user web UI, user port 5477, and admin web UI, admin port 4477; each port has its own page and its own session ([sessions](../concepts/05-roles-and-auth.md#sessions)) |
| Role | everyone before the login. The admin port lets in a security admin or an admin only |
| Flow | [1](../concepts/02-user-flows.md#1-first-start-and-setup), step 9; [3](../concepts/02-user-flows.md#3-connect-a-client); [4](../concepts/02-user-flows.md#4-a-version-is-blocked), step 3 |
| Path | `/login`; the OIDC button posts to `/login/oidc`, and the provider sends the browser back to `/login/oidc/callback`. Every page without a valid session of this port leads here and back after the login: the session check passes the path as `next`, and the login goes back to it only when it is a local path ([languages](../concepts/13-languages.md#a-users-choice) has the rule) |
| Width | web screen, 100 columns at most |

## Normal, admin port

```text
mirror admin
----------------------------------------------------------------------------------------------------

  Log in

  User name       [alice______________________]
  Password        [***************************]

                  [ Log in ]

  ----------------------------------------------
                  [ Log in with OIDC ]

  Break-glass >
```

## Normal, user port

```text
mirror
----------------------------------------------------------------------------------------------------

  Log in

  User name       [bob________________________]
  Password        [***************************]

                  [ Log in ]

  ----------------------------------------------
                  [ Log in with OIDC ]
```

## Break-glass, admin port

```text
mirror admin
----------------------------------------------------------------------------------------------------

  Break-glass

  Secret          [***************************]
                  each attempt: alert

                  [ Log in ]

  Log in >
```

## Empty: local accounts off, OIDC only

```text
mirror
----------------------------------------------------------------------------------------------------

  Log in

                  [ Log in with OIDC ]
```

## Errors

```text
  Log in

! Login failed    wrong user name or password

  User name       [alice______________________]
  Password        [___________________________]
                  [ Log in ]
```

```text
  Log in

! Login failed    6 failures; next try in 60 s

  User name       [alice______________________]
  Password        [___________________________]
                  [ Log in ]   disabled for 60 s
```

```text
mirror admin
----------------------------------------------------------------------------------------------------

  Log in

! Login failed    this account has no admin role; use the user web UI
                  User web UI >
```

```text
  Log in

! OIDC login failed   the provider did not answer; try again, or use the break-glass admin

  User name       [___________________________]
  Password        [___________________________]
                  [ Log in ]

  ----------------------------------------------
                  [ Log in with OIDC ]
```

```text
  Log in

! OIDC login failed   no role for this account; ask an admin to map one of your groups

                  [ Log in with OIDC ]
```

```text
  Log in

  Logged in       Continue >
```

```text
mirror
----------------------------------------------------------------------------------------------------

  Log in

! Setup not done   no account exists yet
```

```text
mirror admin
----------------------------------------------------------------------------------------------------

! Plain HTTP      password and session in clear text      admin.tls = "off"   mirror.toml

  Log in

  User name       [alice______________________]
  Password        [___________________________]
                  [ Log in ]
```

```text
  Log in

  Session ended   30 min without a request

  User name       [alice______________________]
  Password        [___________________________]
                  [ Log in ]
```

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| User name, password | empty fields; paste and password managers work | | `POST`; checks the local account ([local accounts](../concepts/05-roles-and-auth.md#local-accounts)); starts a session of this port with a new id; writes the audit log |
| Log in with OIDC | only when OIDC is set up and the port has a public address | `oidc.issuer`, `user.public_url` or `admin.public_url` | starts the authorization code flow ([OIDC login](../concepts/05-roles-and-auth.md#oidc-login)) with a page `Log in with OIDC   Continue >` that sends the browser on to the provider at once |
| Local login fields | only while local accounts are on | `auth.local_accounts` | |
| Break-glass | admin port only | whether a break-glass admin exists | link to the break-glass form |
| Secret | an empty field | | `POST`; logs in the break-glass admin for 1 hour at most; every attempt writes the audit log and raises an alert ([break-glass admin](../concepts/05-roles-and-auth.md#break-glass-admin)) |
| `! Login failed` | the same text for a wrong user name, a wrong password, and a disabled password, so the page does not tell which accounts exist; `danger` | | |
| Waiting time | after 5 failures in a row the wait doubles from 30 s up to 1 h; the button is off until then | the failed-login count of this node | |
| No admin role | after the password or the OIDC login was checked, for a reader or a developer on the admin port | role | link to `user.public_url` when it is set |
| OIDC errors | the messages of [fail closed](../concepts/05-roles-and-auth.md#fail-closed) and of the [OIDC login](../concepts/05-roles-and-auth.md#oidc-login), under the label `OIDC login failed`; the page shows the forms again | | |
| Logged in | after an OIDC login: the page sends the browser on to the page the login started from at once, without a script; the link is for a browser that does not | `next` of the login | link to that page |
| Setup not done | on the user port while no user exists; no form | setup mode | none |
| Plain HTTP | on a port in plain HTTP mode on an address that is not loopback; `danger` | `<port>.tls`, `<port>.addresses` | none |
| Session ended | after a forced end, the idle timeout, or the session lifetime | `auth.idle_timeout`, `auth.max_session_age` | none |

| State | What the screen shows |
|---|---|
| Normal | the form for local accounts and the OIDC button where both are on |
| Empty | OIDC only when `auth.local_accounts = false`; local accounts only without `oidc.issuer` or without a public address of the port |
| Error | a `!` line above the form; nothing about whether the user name exists |
| From the config file | the plain HTTP line names the key and the file; the form has no settings |
| Setup mode | no OIDC button, and the OIDC login is closed; user port: `Setup not done`; admin port: every path leads to [setup-wizard](setup-wizard.md). Until the wizard exists (issue #31), every path of the admin port but the static files shows `Setup not done` with status 503 |

The language of the page follows the browser header `Accept-Language`; a user's choice applies after the login.

## Text keys

| Key | English |
|---|---|
| `login.title` | Log in |
| `login.user-name` | User name |
| `login.password` | Password |
| `login.submit` | Log in |
| `login.oidc` | Log in with OIDC |
| `login.break-glass` | Break-glass |
| `login.break-glass-secret` | Secret |
| `login.break-glass-alert` | each attempt: alert |
| `login.back` | Log in |
| `login.failed` | Login failed |
| `login.wrong` | wrong user name or password |
| `login.wait` | <count> failures; next try in <seconds> s |
| `login.disabled-for` | disabled for <seconds> s |
| `login.no-admin-role` | this account has no admin role; use the user web UI |
| `login.user-web-ui` | User web UI |
| `login.oidc-failed` | OIDC login failed |
| `login.oidc-no-answer` | the provider did not answer; try again, or use the break-glass admin |
| `login.oidc-no-role` | no role for this account; ask an admin to map one of your groups |
| `login.oidc-expired` | the login expired or was used; start it again |
| `login.oidc-refused` | the answer of the provider failed a check |
| `login.oidc-only` | OIDC would be the only way in; create the break-glass admin on the host |
| `login.logged-in` | Logged in |
| `login.continue` | Continue |
| `login.setup-not-done` | Setup not done |
| `login.no-account` | no account exists yet |
| `login.plain-http` | Plain HTTP |
| `login.clear-text` | password and session in clear text |
| `login.session-ended` | Session ended |
| `login.session-idle` | <minutes> min without a request |
| `login.session-age` | <hours> h after the login |
| `login.session-forced` | ended by an admin |
| `login.unknown-role` | the role of this account is unknown to this version of mirror; ask an admin |
| `login.address-locked` | too many failed logins from this address; retry later |
| `login.unavailable` | mirror cannot check the login now; retry later |
| `login.form-unreadable` | the login form cannot be read |
