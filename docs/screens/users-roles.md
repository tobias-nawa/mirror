# Users and roles

Lists the users with their role and state, and lets an admin add, change, disable, or remove a user, and set up the
login: local accounts, OIDC with its group mapping, and the break-glass admin.

| Property | Value |
|---|---|
| Web UI | admin web UI, admin port 4477 ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | admin only (`users.write`, `auth.write`; no token holds them). A security admin has no entry in the navigation, and the address answers 403 |
| Flow | none of the six flows of [user flows](../concepts/02-user-flows.md) has a step here. The page is the web UI form of `mirror user` ([flow 6](../concepts/02-user-flows.md#6-headless-operation), step 6) and of the login settings |
| Width | 100 columns at most |
| Rules | [roles and permissions](../concepts/05-roles-and-auth.md#roles-and-permissions), [local accounts](../concepts/05-roles-and-auth.md#local-accounts), [OIDC login](../concepts/05-roles-and-auth.md#oidc-login), [break-glass admin](../concepts/05-roles-and-auth.md#break-glass-admin), [sessions](../concepts/05-roles-and-auth.md#sessions) |

The frame around the page is the [layout](README.md#layout) of the web UIs.
A `!` marks something that is wrong.

Built so far: the list of users with role, kind of login, state, and open sessions; `Add user`; the page of one
user with `Save` of the role, `Set one-time password`, `End sessions`, `Disable` and `Enable`, and the link to the
tokens of the user; and `Create` or `Rotate` of the break-glass admin with the secret shown once. Not built yet:
the last login, `Mark password compromised`, `Remove`, and the login settings (local accounts and OIDC with its
group mapping).

## Normal

The admin `bob` is logged in. OIDC is set up in `mirror.toml`.

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

Users and roles

Users   6                                                                        [ Add user... ]
Name          Role             Login        State                Last login         Sessions
bob           admin            local        enabled              2026-12-18 08:02   1         you
alice         security-admin   oidc         enabled              2026-12-18 09:40   2    [ Edit ]
carol         developer        oidc         enabled              2026-12-18 11:15   1    [ Edit ]
dave          reader           oidc         enabled              2026-12-11 16:30   0    [ Edit ]
erin          developer        local        ! password disabled  2026-12-02 10:05   0    [ Edit ]
break-glass   admin            break-glass  enabled              never              0

Login
  Local accounts   on                                                                  [ Change ]
  OIDC             https://login.example.org/   client mirror        file mirror.toml:60
  Groups claim     groups                                            file mirror.toml:64
  Group            Role
  mirror-admins    admin                                             file mirror.toml:67
  mirror-security  security-admin                                    file mirror.toml:68
  engineering      developer                                         file mirror.toml:69
  Break-glass      created 2026-11-02   secret rotated 2026-11-02                [ Rotate... ]
```

## Edit a user

A local account. The role of an OIDC user comes from its groups and has no field here.

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

Users and roles > erin

Name        erin            local
Role        [developer      v]                                                           [ Save ]
State       ! password disabled: 100 failed logins                     [ Set one-time password... ]
Sessions    0
Tokens      2 active                                                                    [ Tokens ]

[ Mark password compromised ]   [ End sessions ]   [ Disable ]   [ Remove... ]
```

An OIDC user shows `Role  developer  from group engineering` and has no `Set one-time password`.

## Add a user

A local account. The admin types a one-time password, which the user changes at the first login.

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

Users and roles > Add

Name                 [frank________]
Role                 [developer      v]
One-time password    [***************____]   15 to 128 characters
Repeat               [***************____]

[ Add ]   [ Cancel ]
```

## Break-glass secret, shown once

`Rotate...` asks for a confirmation, then shows the new secret once. The old secret stops working at once.

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

Users and roles > Break-glass

Secret      XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX                                   [ Copy ]
            shown once; keep it offline
Rotated     2026-12-18 12:00 UTC   bob

[ Done ]
```

After `Done`, or when the page is left, the secret is gone from the page and cannot be shown again.

## Empty

The state right after the setup wizard: one admin, no OIDC, no break-glass admin.

```text
Users   1                                                                        [ Add user... ]
Name          Role             Login        State                Last login         Sessions
bob           admin            local        enabled              2026-12-18 08:02   1         you

Login
  Local accounts   on                                                                  [ Change ]
  OIDC             off                                                                  [ Set up ]
  Break-glass      none                                                                 [ Create ]
```

## Errors

```text
! not saved: bob is the last enabled admin
! not saved: no user changes the own role or state
! not added: name frank exists
! not added: password shorter than 15 characters
! not added: password is on the list of common passwords
! OIDC login: provider did not answer since 09:10 UTC                    local and break-glass work
! role unknown: auditor; login refused for gary
! not saved: OIDC needs a break-glass admin while local accounts are off
```

| Line | When |
|---|---|
| `last enabled admin` | removing, disabling, or demoting the last enabled admin |
| `own role or state` | a user changes the own role, or disables the own account; the own row has no `Edit` |
| `name exists`, `password` | the rules of [local accounts](../concepts/05-roles-and-auth.md#local-accounts): length, blocklist, the user name |
| `OIDC login` | the provider does not answer; sessions, tokens, local accounts, and the break-glass admin keep working |
| `role unknown` | the stored role of a user is not one this version knows; the user gets no permission |
| `OIDC needs a break-glass admin` | OIDC is turned on while `auth.local_accounts` is off and no break-glass admin exists |

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Users | name, role, kind of login, state, last login on this node, open sessions | the users; last login and sessions from node state | `listUsers` |
| `Add user...`, `Add` | name, role, one-time password twice | | creates a local account, `users.write`; writes the audit log without the password. Same as `mirror user add` |
| Role | the role of a local account; for an OIDC user the group it comes from | the user; the group mapping | `Save`: changes the role, `users.write`; ends all sessions of the user; writes the audit log |
| State | `enabled`, `disabled`, or `password disabled` after 100 failed logins | the user | |
| `Set one-time password...` | a password the user changes at the next login | | `users.write`; ends all sessions of the user; writes the audit log without the password |
| `Mark password compromised` | a confirmation | | forces a change at the next login and ends all sessions; writes the audit log |
| `End sessions` | | | ends every session of the user on both ports; writes the audit log |
| `Disable`, `Enable` | | | `users.write`; disabling ends sessions and personal tokens from the next request; writes the audit log |
| `Remove...` | a confirmation that names the tokens of the user | | `users.write`; writes the audit log. The audit log keeps every entry that names the user |
| `Tokens` | a link | | opens `tokens` filtered by the user |
| Local accounts | `auth.local_accounts` | the settings | `Change`, `auth.write`; writes the audit log |
| OIDC | issuer, client id, groups claim, group mapping, each with its source | `[oidc]`, `[oidc.role_map]` | `Set up` and `Change` for keys that the file does not set, `auth.write`; writes the audit log. The client secret is a field to write, never shown |
| Break-glass | whether it exists, created, last rotation | the break-glass account | `Create` or `Rotate...`: mirror makes the secret and shows it once, `auth.write`; writes the audit log without the secret. Same as `mirror user break-glass` |

- No user changes their own role or enables their own disabled account
  ([roles and permissions](../concepts/05-roles-and-auth.md#roles-and-permissions)).
- The page never shows a password, a password hash, or a secret after it was shown once.
- What each role may do is in [roles and permissions](../concepts/05-roles-and-auth.md#roles-and-permissions); the
  page shows the role name only.

## Text keys

| Key | English |
|---|---|
| `users-roles.title` | Users and roles |
| `users-roles.users` | Users <count> |
| `users-roles.add` | Add user... |
| `users-roles.name` | Name |
| `users-roles.role` | Role |
| `users-roles.login` | Login |
| `users-roles.state` | State |
| `users-roles.sessions` | Sessions |
| `users-roles.you` | you |
| `users-roles.edit` | Edit |
| `users-roles.enabled` | enabled |
| `users-roles.disabled` | disabled |
| `users-roles.password-disabled` | password disabled |
| `users-roles.login-title` | Login |
| `users-roles.break-glass` | Break-glass |
| `users-roles.break-glass-created` | created <date> |
| `users-roles.none` | none |
| `users-roles.create` | Create |
| `users-roles.rotate` | Rotate... |
| `users-roles.add-title` | Add |
| `users-roles.one-time-password` | One-time password |
| `users-roles.password-hint` | 15 to 128 characters |
| `users-roles.repeat` | Repeat |
| `users-roles.add-submit` | Add |
| `users-roles.set-password` | Set one-time password... |
| `users-roles.end-sessions` | End sessions |
| `users-roles.enable` | Enable |
| `users-roles.disable` | Disable |
| `users-roles.password-ends-sessions` | ends all sessions of the user |
| `users-roles.secret` | Secret |
| `users-roles.secret-shown-once` | shown once; keep it offline |
| `users-roles.rotated` | Rotated |
| `users-roles.rotate-confirm` | a new secret; the old one stops working at once |
| `users-roles.create-confirm` | creates the break-glass admin and shows its secret once |
| `users-roles.password-repeat` | not saved: the two passwords differ |
| `users-roles.not-added` | not added: <reason> |
| `users-roles.not-saved` | not saved: <reason> |
