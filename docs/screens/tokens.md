# Tokens

Lists tokens with their scope, expiry, and last use, and creates, rotates, and revokes them. A new token value is
shown once.

| Property | Value |
|---|---|
| Web UI | user web UI, user port 5477: one's own tokens. Admin web UI, admin port 4477: one's own tokens, machine tokens, and the tokens of other users ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | every role, for its own tokens: a reader creates API tokens only, a developer and higher also pull tokens. Machine tokens and the tokens of other users: admin only (`tokens.write`, which no token holds) |
| Flow | [3. Connect a client](../concepts/02-user-flows.md#3-connect-a-client), steps 2 to 4; [5. Incident response](../concepts/02-user-flows.md#5-incident-response), step 6 |
| Width | 100 columns at most |
| Rules | [tokens](../concepts/05-roles-and-auth.md#tokens), [login and tokens](../use/config-reference.md#login-and-tokens) |

The frame around the page is the [layout](README.md#layout) of the web UIs.
A `!` marks something that is wrong. The current time is
2026-12-18 12:00 UTC. A token value in this document is a placeholder of `X`; a real value has 256 random bits.

Built so far: both web UIs show the lists, the form, the value shown once, `Rotate`, and `Revoke` with its
confirmation, at `/tokens`, `/tokens/new`, and `/tokens/<id>/revoke`. Each change is one call of the core with the
person of the session; the core checks the role again and writes the audit log. The form offers only the kinds and
scopes the role may put on a token on that port. Not built yet: the column `Last used`, which needs the last use from
node state.

## User web UI: own tokens

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

Tokens

My tokens   3                                                                  [ Create token... ]
Name          Kind   Scope                  Created      Expires      Last used          State
laptop        pull   all mirrors            2026-11-03   2027-02-01   2026-12-18 11:52   active
                                                                            [ Rotate ] [ Revoke ]
build-box     pull   npm-main, go-main      2026-12-10   2027-03-10   never              active
                                                                            [ Rotate ] [ Revoke ]
exemptions    api    exemptions.request     2026-09-01   2026-11-30   2026-11-28 17:40   expired
```

## Create a token

On the user web UI the scopes of an API token are `packages.read` and `exemptions.request`. On the admin web UI a
security admin or an admin can choose any scope of the own role, except those no token holds.

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

Tokens > Create

Name       [build-box_____]
Kind       (x) pull   ( ) api
Mirrors    ( ) all   (x) named   [x] npm-main   [x] go-main   [ ] pypi-html
Expires    [90___] days   at most 365

[ Create ]   [ Cancel ]
```

## Token value, shown once

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------

Tokens > build-box

Token      mirror_pull_k7q2m9_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX              [ Copy ]
           shown once
Id         k7q2m9
Scope      pull   npm-main, go-main
Expires    2027-03-10 12:00 UTC

[ Done ]   Client setup
```

After `Done`, or when the page is left, the value is gone. The list shows the id and the name, never the value.

## Rotate

`Rotate` creates a successor with the same name, scope, and owner, and shows its value once. The old token works for
`auth.token_rotation_overlap` more, 24 hours by default.

```text
laptop        pull   all mirrors            2026-12-18   2027-03-18   never              active
laptop        pull   all mirrors            2026-11-03   2027-02-01   2026-12-18 11:52   rotated
                                                              works until 2026-12-19 12:00 UTC
```

## Admin web UI

`bob` sees his own tokens, the machine tokens, and the tokens of other users. `ci-runner-1` expires in 9 days, which
raises the alert `token-expiring`.

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

Tokens

My tokens   1                                                                  [ Create token... ]
Name          Kind   Scope                  Created      Expires      Last used          State
bob-laptop    pull   all mirrors            2026-11-02   2027-01-31   2026-12-18 08:10   active

Machine tokens   2                                                     [ Create machine token... ]
Name          Kind   Scope                  Created      Expires      Last used          State
ci-runner-1   pull   all mirrors            2026-09-28   2026-12-27   2026-12-18 11:58   active
              ! expires in 9 days                                           [ Rotate ] [ Revoke ]
siem-export   api    audit.read             2026-10-15   2027-10-15   2026-12-18 11:00   active
                                                                            [ Rotate ] [ Revoke ]

Tokens of users   User [all       v]   State [active   v]
Name          Owner   Kind   Scope              Created      Expires      Last used        State
laptop        carol   pull   all mirrors        2026-11-03   2027-02-01   2026-12-18 11:52 active
                                                                                       [ Revoke ]
build-box     carol   pull   npm-main, go-main  2026-12-10   2027-03-10   never            active
                                                                                       [ Revoke ]
```

## Empty

```text
My tokens   0                                                                  [ Create token... ]
```

## Errors

```text
! not created: expires after 400 days; at most 365 days
! not created: scope exemptions.approve; no token holds it
! not created: scope audit.read on the user web UI; create it on the admin web UI
! not created: pull token needs role developer
! not revoked: audit-unavailable
```

| Line | When |
|---|---|
| `expires after` | the lifetime is longer than `auth.token_max_expiry` |
| `no token holds it` | `users.write`, `tokens.write`, `auth.write` for any token; `exemptions.approve` and `packages.release` for a machine token as well ([tokens](../concepts/05-roles-and-auth.md#tokens)) |
| `on the user web UI` | a personal API token with a scope other than `packages.read` and `exemptions.request` is created on the admin port only |
| `needs role developer` | a reader asks for a pull token |
| `audit-unavailable` | the audit log entry cannot be written; nothing changed |

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Token rows | name, kind, scope (mirrors of a pull token, scopes of an API token), created, expires, last use on this node, state: `active`, `rotated`, `expired`, `revoked` | the token record; the last use from node state | |
| Expiry warning | a machine token that expires within 14 days | the token record; the alert `token-expiring` | |
| `Create token...`, `Create` | name, kind, mirrors or scopes, lifetime with `auth.token_expiry` filled in | the role of the user and the settings | creates a personal token; writes the audit log with the id, never the value |
| `Create machine token...` | the same form, without an owner | | admin only, `tokens.write`; writes the audit log. Same as `mirror token create` |
| Token value | the value, once, with `Copy` | the answer that creates the token | |
| Id | the part of the token that logs and the audit log name | the token record | |
| `Client setup` | a link | | opens `client-setup` |
| `Rotate` | creates the successor and shows its value once; the old row shows until when it works | | writes the audit log. Same as `mirror token rotate` |
| `Revoke` | a confirmation that names the token | | in effect from the next request; the row stays with the state `revoked`; writes the audit log. Same as `mirror token revoke` |
| Tokens of users | the tokens of every user, filtered by user and state | the token records | admin only: `Revoke`, never `Rotate`: a rotation would show the new value of a person's credential to the admin |

- The web UI and the command line are the only places that create, rotate, or revoke a token; no API route does
  ([tokens](../concepts/05-roles-and-auth.md#tokens)).
- Expired and revoked tokens stay in the list with their id, so a later use in the audit log names the right token.

## Text keys

| Key | English |
|---|---|
| `tokens.title` | Tokens |
| `tokens.mine` | My tokens <count> |
| `tokens.create` | Create token... |
| `tokens.machine` | Machine tokens <count> |
| `tokens.create-machine` | Create machine token... |
| `tokens.of-users` | Tokens of users |
| `tokens.user` | User |
| `tokens.state` | State |
| `tokens.all` | all |
| `tokens.filter` | Filter |
| `tokens.name` | Name |
| `tokens.owner` | Owner |
| `tokens.kind` | Kind |
| `tokens.scope` | Scope |
| `tokens.created` | Created |
| `tokens.expires` | Expires |
| `tokens.all-mirrors` | all mirrors |
| `tokens.rotate` | Rotate |
| `tokens.revoke` | Revoke |
| `tokens.expires-in` | expires in <age> |
| `tokens.works-until` | works until <time> |
| `tokens.create-title` | Create |
| `tokens.create-machine-title` | Create machine token |
| `tokens.mirrors` | Mirrors |
| `tokens.named` | named |
| `tokens.scopes` | Scopes |
| `tokens.days-max` | days, at most <days> |
| `tokens.create-submit` | Create |
| `tokens.token` | Token |
| `tokens.shown-once` | shown once |
| `tokens.id` | Id |
| `tokens.old-token` | Old token |
| `tokens.done` | Done |
| `tokens.revoke-confirm` | refused from the next request |
| `tokens.days-invalid` | not created: expires: a whole number of days from 1 |
| `tokens.days-over` | not created: expires: at most <max> days |
| `tokens.not-created` | not created: <reason> |
| `tokens.not-revoked` | not revoked: <reason> |
| `tokens.not-rotated` | not rotated: <reason> |
| `tokens.no-such-token` | no such token |
