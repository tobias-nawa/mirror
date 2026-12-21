# Screens

ASCII mockups of the pages of the user web UI and the admin web UI: one file per screen, with its elements, actions,
states, and text keys. Built so far: the frame of every screen below (header, navigation, and the menu with
`Language` and `Log out`), [login](login.md), [tokens](tokens.md), [exemptions](exemptions.md),
[users-roles](users-roles.md), [audit-log](audit-log.md), the alerts of the [dashboard](dashboard.md),
[mirrors-list](mirrors-list.md), [mirror-add](mirror-add.md), [mirror-detail](mirror-detail.md), and
[client-setup](client-setup.md). Each of these files says what is not built yet. The other
screens are planned design.

| Screen | Web UI and port | Roles | Flow of [user flows](../concepts/02-user-flows.md) |
|---|---|---|---|
| [setup-wizard](setup-wizard.md) | admin, 4477, setup mode only | whoever holds the setup code | 1 |
| [login](login.md) | user, 5477, and admin, 4477 | everyone; on the admin port security admin and admin | 1, 3, 4 |
| [dashboard](dashboard.md) | admin, 4477 | security admin, admin | 1 |
| [mirrors-list](mirrors-list.md) | user, 5477, read only; admin, 4477 | reader and higher | 2, 5 |
| [mirror-add](mirror-add.md) | admin, 4477 | admin | 2 |
| [mirror-detail](mirror-detail.md) | user, 5477, read only; admin, 4477 | reader and higher; changes by security admin and admin | 2, 3 |
| [package-detail](package-detail.md) | user, 5477, read only; admin, 4477 | reader and higher; actions by developer and higher | 4, 5 |
| [blocked-page](blocked-page.md) | user, 5477, and admin, 4477 | reader and higher; ask for an exemption by developer and higher | 4 |
| [client-setup](client-setup.md) | user, 5477, and admin, 4477 | reader and higher; pull token by developer and higher | 3 |
| [exemptions](exemptions.md) | user, 5477, own requests; admin, 4477, every request and exemption | developer and higher; on the admin port security admin and admin | 4 |
| [tokens](tokens.md) | user, 5477, own tokens; admin, 4477, also machine tokens and the tokens of other users | every role for its own tokens; the others admin only | 3, 5 |
| [audit-log](audit-log.md) | admin, 4477 | security admin, admin | 5 |
| [quarantine-queue](quarantine-queue.md) | admin, 4477 | security admin, admin | 5 |
| [storage](storage.md) | admin, 4477 | admin; security admin read only | none |
| [users-roles](users-roles.md) | admin, 4477 | admin | none; the web form of `mirror user` of 6 |
| [security-defaults](security-defaults.md) | admin, 4477 | security admin, admin; login and token rows by admin only | 1 |

The pages of the terminal UI are [tui-status](tui-status.md), [tui-updates](tui-updates.md),
[tui-database](tui-database.md), [tui-certificates](tui-certificates.md), and [tui-help](tui-help.md). Their rules
are in [operation on the host](../concepts/11-host-operation.md#the-terminal-ui).

## Rules for every screen

- A web screen is drawn at 100 columns at most. Each file says so at the top. A terminal UI screen is drawn at 80.
- Text is English. Every text has a key ([text keys](#text-keys)); the German text follows decision
  [0028](../decisions/0028-web-ui-languages.md).
- Keywords and numbers. The only sentence on a screen is the message of a block or an error, in the form of
  [the style guide](../contribute/style.md#error-messages-and-screen-text).
- A label carries its unit: `3 days`, `45.6 MB`, `2026-12-18 18:55 UTC`. Times are UTC.
- A sign only where something is wrong: `!` at the start of a line or a cell.
- A user never sees a control that their role cannot use. The user web UI has no control that changes a setting
  ([decision 0015](../decisions/0015-three-ports.md)).
- A value that the config file sets is read only and names the file
  ([which value wins](../concepts/07-configuration.md#which-value-wins)). The source of a value shows on detail pages
  and forms, never in lists.
- Every action that changes something is one operation of the core and writes the audit log
  ([architecture](../concepts/06-architecture.md#one-change-by-a-user-and-by-an-admin)). Each has a row in
  [web UI actions](../concepts/07-configuration.md#web-ui-actions-and-their-equivalents).
- Each file shows the states that matter: empty, normal, a blocked version where the screen has versions, a value from
  the config file, and an error.

## Signs in the mockups

| Sign | Means |
|---|---|
| `[ Save ]` | a button |
| `[npm-main____]` | a text field, with its value or empty |
| `[npm        v]` | a list to choose from |
| `( )`, `(*)` | one choice of several |
| `[ ]`, `[x]` | a check box |
| `name >` | a link to another screen |
| `!` | something is wrong |
| `...` | the value goes on; the full value is in the title of the element and can be copied |

No color in ASCII. Where a screen needs color, the table of elements names a role:

| Color role | For |
|---|---|
| `danger` | a line with `!` |
| `muted` | a read-only value, a default |
| `primary` | the one main button of a page |

## Layout

Every page after the login has a header of two lines and the content below it. The states in each file show the
content only.

Admin web UI, admin port 4477:

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------
```

User web UI, user port 5477:

```text
mirror                                                                          carol  developer v
Mirrors  Exemptions  Tokens  Client setup
----------------------------------------------------------------------------------------------------
```

The menu under the user name:

```text
                                                                                carol  developer v
                                                                           +-----------------------+
                                                                           | Language  [browser v] |
                                                                           | Password >            |
                                                                           | Sessions >            |
                                                                           | Log out               |
                                                                           +-----------------------+
```

| Element | Shows | Value from | Action |
|---|---|---|---|
| `mirror admin`, `mirror` | which web UI this is | the port of the request | link to the start page |
| Navigation | the screens the role may open; a count after `Exemptions` (open requests) and `Quarantine` (files) on the admin web UI | role ([roles and permissions](../concepts/05-roles-and-auth.md#roles-and-permissions)); counts from the store | link |
| User name and role | the logged-in user | session | opens the menu |
| Language | `browser` (German `Browser`), then each language by its own name in every UI language: `English`, `Deutsch` | the field `language` of the user record ([decision 0067](../decisions/0067-language-choice-in-the-user-record.md), [languages](../concepts/13-languages.md#a-users-choice)) | `POST /account/language`; changes the language of the pages of both web UIs |
| Password, Sessions | links to the screens of one's own account (planned) | | |
| Log out | | | `POST`; ends the session of this port ([sessions](../concepts/05-roles-and-auth.md#sessions)) |

The admin navigation shows every entry to an admin. A security admin does not see `Users` and sees `Storage` read
only. `Client
setup` is a link on [mirror-detail](mirror-detail.md) in the admin web UI. The user navigation shows every entry to a
developer and higher; a reader does not see `Exemptions`.

## Navigation map

```text
admin web UI, port 4477                         user web UI, port 5477

setup-wizard (setup mode only)
   |
login                                    |      login
   |                                     |        |
dashboard (start page)                   |      mirrors-list (start page)
   |                                     |        |
   +-- mirrors-list                      |        +-- mirror-detail
   |      +-- mirror-add                 |        |      +-- client-setup
   |      +-- mirror-detail              |        |      +-- package-detail
   |             +-- client-setup        |        |             +-- blocked-page
   |             +-- package-detail      |        |             +-- exemptions (ask)
   |                    +-- blocked-page |        +-- exemptions
   |                    +-- exemptions   |        +-- tokens
   +-- exemptions                        |        +-- client-setup
   +-- quarantine-queue                  |
   +-- audit-log                         |      a link in a client error -> blocked-page
   +-- tokens                            |
   +-- storage                           |
   +-- users-roles                       |
   +-- security-defaults                 |
```

The admin web UI also has every page of the user web UI, with the controls of the admin's role
([user flows](../concepts/02-user-flows.md#flows-screens-and-commands)).

| Path | Screen |
|---|---|
| `/` | `dashboard` on the admin port, `mirrors-list` on the user port |
| `/setup` | `setup-wizard`; in setup mode every path of the admin port leads here |
| `/login` | `login` |
| `/mirrors` | `mirrors-list` |
| `/mirrors/new` | `mirror-add`, admin port only |
| `/mirrors/<name>` | `mirror-detail` |
| `/mirrors/<name>/packages/<package>` | `package-detail`; a `/` in the name is `%2F` |
| `/mirrors/<name>/packages/<package>/versions/<version>` | `blocked-page`; the link in a client error |
| `/client-setup` | `client-setup` |
| `/exemptions` | `exemptions`: one's own requests on the user port, every request on the admin port |
| `/tokens` | `tokens` |
| `/audit-log` | `audit-log`, admin port only |
| `/quarantine` | `quarantine-queue`, admin port only |
| `/storage` | `storage`, admin port only |
| `/users` | `users-roles`, admin port only |
| `/security` | `security-defaults`, admin port only |

Every other path of a web UI answers 404. The paths of the APIs are under `/api/` (`docs/concepts/08-api.md`,
planned).

## Text keys

Each file lists the keys of its text under the mockups. The prefixes:

| Prefix | Text |
|---|---|
| `common.` | navigation, buttons, and column heads that more than one screen shows |
| `<screen>.` | the text of one screen, named like its file |
| `reason.` | the short text of a reason code or an error code of [the policy model](../concepts/04-policy-model.md#reason-codes) |
| `status.` | the status word of a decision, one key per action of the policy |
| `unit.` | units: plurals of whole days, and the short durations of [the languages concept](../concepts/13-languages.md#dates-times-numbers-and-sizes) |

| Key | English |
|---|---|
| `common.brand` | mirror |
| `common.brand-admin` | mirror admin |
| `common.nav.dashboard` | Dashboard |
| `common.nav.mirrors` | Mirrors |
| `common.nav.exemptions` | Exemptions |
| `common.nav.quarantine` | Quarantine |
| `common.nav.audit-log` | Audit log |
| `common.nav.tokens` | Tokens |
| `common.nav.storage` | Storage |
| `common.nav.users` | Users |
| `common.nav.security` | Security |
| `common.nav.client-setup` | Client setup |
| `common.menu.language` | Language |
| `common.menu.language-browser` | browser |
| `common.menu.password` | Password |
| `common.menu.sessions` | Sessions |
| `common.menu.log-out` | Log out |
| `common.save` | Save |
| `common.back` | back |
| `common.language-unknown` | not saved: unknown language. Choose one from the menu. |
| `common.not-saved` | not saved: <code> |
| `common.cannot-read` | cannot read: <reason> |
| `common.cancel` | Cancel |
| `common.edit` | Edit |
| `common.add` | Add |
| `common.remove` | Remove |
| `common.find` | Find |
| `common.more` | <count> more |
| `common.from-file` | <file> |
| `common.level.default` | default |
| `common.level.global` | global |
| `common.time-utc` | <date> <time> UTC |
| `common.none` | none |
| `common.on` | on |
| `common.off` | off |
| `unit.days:one`, `unit.days:other` | <count> day, <count> days |
| `unit.age` | <days> d <hours> h |
| `unit.age-d` | <days> d |
| `unit.age-h-min` | <hours> h <minutes> min |
| `unit.age-h` | <hours> h |
| `unit.age-min` | <minutes> min |
| `status.serve` | served |
| `status.block` | blocked |
| `reason.ok` | ok |
| `reason.cooldown-active` | too new, age <age>, cooldown <cooldown> |
| `reason.publish-time-missing` | no publish time |
| `reason.deny-list` | denied: <reason> |
| `reason.malware` | reported as malware: <id> |
| `reason.feed-unavailable` | feed too old, age <age>, max <max> |
| `reason.hash-mismatch` | hash differs from the record |
| `reason.hash-missing` | no hash in the metadata |
| `reason.private-namespace` | private namespace: <namespace> |
| `reason.install-script` | install script blocked |
| `reason.external-source` | dependency from outside the registry: <dependency> |
| `reason.blob-damaged` | stored file damaged; fetched again |
| `reason.exemption` | exemption until <time> |
| `reason.allow-list` | allowed: <reason> |
| `reason.dry-run` | dry run: would block <code> |
| `reason.malware-release` | released until <time> |
| `reason.upstream-unavailable` | upstream not reachable |

`<name>` in the English column is a placeholder. A reason text stands next to its code, never in place of it.
