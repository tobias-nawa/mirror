# Operation on the host

How the people who run the machine operate mirror on that machine: the commands, the terminal UI, and the local socket
through which both reach the running mirror.

Planned design: the binary only prints its version today. The terms are defined in `docs/concepts/01-overview.md`.
Screens are in `docs/screens/` (see [Screens](#screens)).

## Who does what

Three groups work with mirror. Each has its own way in, and no way is a back door to another.

| Group | Works with | Proves identity with | Does |
|---|---|---|---|
| Operators of the host | the commands and the terminal UI, through the local socket | the operating system account, as a member of the operator group | installs, starts, and stops mirror; writes and reloads the config file; reads the state of the service and the machine; backups, certificates, updates, cluster nodes |
| Admins | the admin web UI and the admin API, on the admin port | a login or an API token (`docs/concepts/05-roles-and-auth.md`) | policy, mirrors, users, tokens, exemptions, the audit log, alerts |
| Users and systems | the user web UI and the user API on the user port; package clients on the repository port | a login, an API token, or a pull token | read why a version is blocked, ask for an exemption, manage their own tokens, pull packages |

- One person can be in more than one group. The groups are ways in, not people.
- The local socket carries the same service calls as the admin API ([decision 0034](../decisions/0034-local-socket-for-commands.md)).
  An operator can do on the host what an admin can do on the admin port, and the things in the next table.
- The terminal UI shows the service and the machine: load, memory, disk, reachability, backups, certificates,
  updates, and the cluster. Numbers of the policy, such as blocked versions or exemptions, belong to the admin web UI
  ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)).

### What only the operator of the host can do

| Action | Why it stays on the host | Command |
|---|---|---|
| Start, stop, and restart mirror | the service manager of the operating system owns the process | `mirror serve`, the service manager |
| Write the config file and put it in force | whoever writes the file controls mirror (trust boundary 6 of `docs/concepts/01-overview.md`) | `mirror config check`, `mirror config reload` |
| Create the first admin when the admin web UI is off | no admin exists who could log in | `mirror user add <name> --role admin` |
| Create or replace the break-glass admin when its secret is lost | the account is the way in when every other login fails | `mirror user break-glass` |
| Restore a backup of the database | mirror must be stopped, so no port is there to ask | `mirror backup restore` |
| Install a new version of mirror | it runs with the rights of the person, never as a step of the service ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)) | `mirror update` (issue #105) |
| Apply pending migrations when `database.migrate_at_start` is `false` | the database must not change under a running server ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)) | `mirror database migrate` (issue #103) |
| Take a node out of service before a restart | the load balancer must see the node go before it stops ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)) | `mirror drain` |
| Open the cluster port, add or remove a node, recover a cluster that lost its majority for good | a person decides these steps ([decision 0036](../decisions/0036-mirror-assigns-the-kinds-of-nodes.md), [decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) | `mirror cluster ...` (issue #110) |
| Read the CA key, the database key, and the setup code | they are files that only the service user can read | none: no command prints them |
| Read the audit log when the admin web UI and the admin API are both off | no other way to see who pulled a version | `mirror audit export` |

## The local socket

Commands and the terminal UI reach the running mirror through a Unix domain socket on the same machine
([decision 0034](../decisions/0034-local-socket-for-commands.md),
[net.UnixListener](https://pkg.go.dev/net#UnixListener)). The serving process stays the only writer of the database,
and no network port and no stored token is needed.

### Where it lives

The socket is the file `mirror.sock` in the socket folder. Two start settings name the folder and the group; they are
proposed here, and the [config reference](../use/config-reference.md) gets them when this concept is accepted.

| Proposed key | Default | Meaning |
|---|---|---|
| `host.socket_dir` | `"mirror-data/run"` | the socket folder. A start setting of the node; a change needs a restart. |
| `host.group` | not set | the operating system group whose members may open the socket. Not set: only the service user can. |

The installer ([decision 0009](../decisions/0009-installer-subcommand.md), issue #45) sets both for the system:

| System | Socket folder | Group the installer creates | Rights on the folder |
|---|---|---|---|
| Linux | `/run/mirror` | `mirror-operators` | owner the service user, group `mirror-operators`, mode 0750; the socket file 0660 |
| macOS | `/var/run/mirror` | `mirror-operators` | the same as on Linux |
| Windows | `C:\ProgramData\mirror\run` | a local group `mirror-operators` | an ACL with inheritance from the parent turned off: full control for the service account, `SYSTEM`, and `Administrators`; read and write for `mirror-operators`; nothing for other accounts |

- Every command reads the same config file as `mirror serve`, from `--config` or `MIRROR_CONFIG`
  (`docs/concepts/07-configuration.md`), and so finds the same socket.
- The installer makes the service user a member of the group, so mirror can give the folder that group.
- The path of a Unix domain socket has a length limit: 108 bytes on Linux
  ([unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)), less on some systems. mirror refuses a socket path
  over 100 bytes at the start, with the path and the limit in the message.
- `root` on Linux and macOS and `Administrators` on Windows pass every file right. They count as operators of the host.

### Windows

Windows has Unix domain sockets of the type `SOCK_STREAM` since build 17063, which shipped in Windows 10 version 1803
([AF_UNIX comes to Windows](https://devblogs.microsoft.com/commandline/af_unix-comes-to-windows/)). The Go package
`net` builds its Unix socket code for Windows. The same announcement says how access is controlled: "Communication over
unix sockets can be secured by controlling the file (or directory) permissions on the pathname sockets (or the parent
directory)", and "for connecting to a stream socket, the connecting process should have write permission on the
socket." So the ACL of the socket folder is the control, as the mode is on Linux and macOS. mirror sets and reads it
with `golang.org/x/sys/windows` ([decision 0025](../decisions/0025-windows-acl-with-x-sys.md)).

Windows sends no ancillary data on these sockets (same source), so it has no form of `SCM_CREDENTIALS`. How mirror
learns the account of the caller on Windows is [open decision 2](#2-the-operating-system-user-on-windows).

### Checks at the start

`mirror serve` creates the socket folder when it does not exist, with the rights of the table above. It refuses to
start, with the path and the reason, when:

| Check | Refused |
|---|---|
| Owner | the folder belongs to another account than the service user |
| Group | `host.group` is set and the folder has another group, or the group does not exist |
| Rights | the folder grants anything to other accounts; on Windows, the ACL names an account or group that the table does not |
| Kind | the folder or the socket path is a symbolic link, a junction, or another kind of file |
| Parents | a parent folder can be written by an account other than `root`, `Administrators`, `SYSTEM`, or the service user, so the folder could be replaced |
| Another mirror | a socket file exists and a process answers on it. A socket file with no process behind it is removed. |

### Who is calling

`server` reads the operating system account of the caller when the connection is accepted
(`docs/concepts/06-architecture.md`). The account is taken from the kernel, never from the call.

| System | How | Source |
|---|---|---|
| Linux | the option `SO_PEERCRED`: user id, group id, and process id of the peer at the time of the connect, through `syscall.GetsockoptUcred` of the standard library | [unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html) |
| macOS | the option `LOCAL_PEERCRED`: the effective user id and the groups of the peer. The standard library has no call for it; `golang.org/x/sys/unix` has `GetsockoptXucred`, so this needs the module in a file for macOS only | [x/sys/unix, GetsockoptXucred](https://pkg.go.dev/golang.org/x/sys/unix?GOOS=darwin#GetsockoptXucred) |
| Windows | open | [open decision 2](#2-the-operating-system-user-on-windows) |

- mirror turns the user id into a name with [`os/user`](https://pkg.go.dev/os/user). Built without cgo, that package
  reads `/etc/passwd` on Linux, so an account from a directory service may have no name. The entry then holds the
  number only.
- No call is refused because the name is unknown: the folder rights decided who may connect.
- The account decides nothing about rights. Whoever can open the socket is an operator
  (`docs/concepts/05-roles-and-auth.md`).

### What goes to the audit log

| Call | Audit log entry |
|---|---|
| Every call that changes something: a user, a token, a reload, a backup, a drain, a renewal, an acknowledged alert | always, in the same transaction as the change |
| Every read of the audit log, the user list, the token list, or the sessions | always: who read which range, with the filters |
| A call that mirror refuses, for example for wrong input | always, with the reason |
| Status calls and the refresh of a page of the terminal UI | never: the terminal UI asks every 2 seconds |

Each entry holds the time, the node id, the actor kind `host`, the user id or SID, the account name where the system
gives one, the call, its input without secrets, and the result. Agreed state changes as a command with this actor, on
the path every other change takes (`docs/concepts/06-architecture.md`). On a node of a cluster the change goes to the
leader through the cluster, as a write on the admin port does.

### Versions

The format of the calls is internal and can change between versions; the command and the server come from the same
binary ([decision 0034](../decisions/0034-local-socket-for-commands.md)). Every call carries the version of the
binary. A server refuses a call from another version, and the command prints both versions and exits with 1. That
happens after a new binary is installed and before the service restarted.

## Commands

### Rules for every command

- Results go to stdout, messages to stderr (`docs/concepts/07-configuration.md`). The output is English, also when the
  terminal UI shows German ([decision 0028](../decisions/0028-web-ui-languages.md)).
- The output for a person is keywords and numbers in aligned columns. Its words are stable: a release adds a line or
  a column, and never renames one without a note in the release notes.
- `--json` prints one JSON object, or for a list one JSON object per line. Field names never change; a release only
  adds fields. Every command that a script needs has it; the table says which.
- Text from outside mirror (package names, versions, upstream addresses, account names from OIDC, messages of an
  upstream) has its control characters replaced by `?` before it is written to a terminal. `--json` escapes them as
  JSON does.
- An action that destroys something or stops serving asks for confirmation on a terminal and needs `--yes` without
  one. The question names the effect: `restore backup 2026-12-18T03:00 over mirror.db? y/N`.
- No command prints a secret, except the one command that creates it, once (`docs/concepts/05-roles-and-auth.md`).
- A command that needs the running mirror and gets no answer says so and changes nothing:

```text
mirror is not running: no answer on /run/mirror/mirror.sock. Start it with the service manager or mirror serve.
cannot open /run/mirror/mirror.sock: permission denied. Ask for membership in the group mirror-operators.
```

### Exit codes

The codes 0 to 3 are those of `docs/concepts/07-configuration.md`. Code 4 is added here.

| Code | Meaning |
|---|---|
| 0 | done; for a command that reports state, nothing needs a person |
| 1 | the command could not do what was asked, or mirror is not running, or the socket cannot be opened; stderr has the reason |
| 2 | wrong usage: unknown command or flag, or a missing argument |
| 3 | `mirror config reload` only: the file is valid, and a key that needs a restart has another value |
| 4 | done, and the state needs a person: an active alert, a newer version of mirror, or a certificate near its end. stdout says what. |

### The command list

"Running" says whether the command needs the running mirror. A command marked "no" reads or writes files with the
rights of the person who runs it; a file that only the service user can read needs that account.

| Command | Does | Running | Exit codes | Output | `--json` |
|---|---|---|---|---|---|
| `mirror serve` | starts mirror in the foreground; the service manager runs it | no | 0 at a clean stop, 1 when the start fails | the log on stderr; the CA fingerprint at the start | no |
| `mirror status` | the state of this node: cluster, load, storage, health, active alerts | yes | 0, 1, 4 | one line per row of the status page | yes |
| `mirror tui` | opens the terminal UI | no: it waits for mirror | 0 at quit, 2 without a terminal | the pages below | no |
| `mirror config init`, `check`, `ca` | write the default file, check the file, show the CA certificate (`docs/concepts/07-configuration.md`) | no | 0, 1, 2 | as 07 says | `check` |
| `mirror config show`, `reload` | the effective settings; apply a changed file (`docs/concepts/07-configuration.md`) | yes | 0, 1, 2, 3 | as 07 says | `show` |
| `mirror user add`, `set-password`, `disable` | add a local account, set a one-time password, disable an account; the other `mirror user` commands are in 07 | yes | 0, 1, 2 | one line that says what changed | `list` |
| `mirror token create`, `revoke`, `list` | machine tokens, as 07 says | yes | 0, 1, 2 | `create`: the token on stdout, once | `list` |
| `mirror backup create` | writes a backup of the database through the running mirror, encrypted with the same key | yes | 0, 1 | the name, the size, and the time of the backup | yes |
| `mirror backup list` | the backups with name, time, size, and reason (`command`, `migration <n>`) | no: with the running mirror it asks the socket, without it reads the folder | 0, 1 | one line per backup | yes |
| `mirror backup restore <name>` | replaces the database with a backup, with mirror stopped; see [Restore](#restore) | no: refuses while mirror runs | 0, 1, 2 | what it replaced and where it kept the old file | no |
| `mirror certs show` | the CA certificate and the server certificates of every port: mode, names, end of validity | yes | 0, 1, 4 | one line per certificate | yes |
| `mirror certs renew` | issues a new server certificate from the CA now, for the ports in the mode `mirror-ca`; clients keep the CA certificate | yes | 0, 1 | the new end of validity | no |
| `mirror update check [--now]` | the result of the last check for a new version; `--now` asks the running mirror to check at once ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)) | yes | 0, 1, 4 | running version, newest version, its release date, the end of its cooldown | yes |
| `mirror update` | installs a new version (issue #105) | no | issue #105 | issue #105 | issue #105 |
| `mirror database status`, `migrate` | the state of the migrations; apply them (issue #103) | issue #103 | issue #103 | issue #103 | issue #103 |
| `mirror drain [--end]` | takes this node out of service: `/readyz` fails, the repository and user listeners close, requests in progress finish, and a voting node hands over its vote ([decision 0036](../decisions/0036-mirror-assigns-the-kinds-of-nodes.md)). Asks first on a single node, where it stops every client. `--end` serves again; a new start serves without it. | yes | 0, 1, 2 | the steps as they finish | no |
| `mirror cluster ...` | opens the cluster port, joins, removes, and shows nodes; issue #110 and `docs/screens/tui-cluster.md` | yes | issue #110 | issue #110 | issue #110 |
| `mirror audit export` | the audit log, filtered; see [Audit export](#audit-export) | yes | 0, 1, 2 | one line per entry | yes |

The work of issue #100 that is not a setting, for the case with the admin web UI and the admin API both off. All of
them need the running mirror, take `--json`, and write an audit log entry.

| Command | Does |
|---|---|
| `mirror blocked list [--mirror <name>]` | the blocked versions with their reason codes (`docs/concepts/04-policy-model.md`) |
| `mirror cache show [--mirror <name>]` | the use of the cache per mirror against its limits (`docs/concepts/09-storage-and-cache.md`) |
| `mirror cache evict <mirror> <package> [<version>]` | evicts the blobs of a package or a version; the hash records stay |
| `mirror alert list`, `mirror alert ack <id>` | the active alerts; acknowledges one |
| `mirror quarantine list`, `mirror quarantine delete <id>` | the quarantined files; deletes one, after confirmation |
| `mirror session list [--user <name>]`, `mirror session end <id>` | the sessions; ends one |

A deny entry needs no command: the file and `mirror config reload` put it in force.

### Status

`mirror status` prints the rows of the status page of the terminal UI, with the same words:

```text
node        mirror-1
cluster     single node, 1 of 1, ready
serving     yes
version     0.4.1, up 12 days
requests    212 per minute
cpu         14%
memory      1.2 of 4 GB
cache       21 of 50 GB
disk        210 GB free
upstreams   7 of 7 reachable
backup      2026-12-18T03:00:00Z
certs       valid 82 days
alerts      0
```

With exit code 4 the lines that need a person come first, each with the alert id.

### Restore

`mirror backup restore <name>` is the way back after a failed upgrade ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)).
The backups, their place, and how many are kept are defined in issue #103.

1. It refuses while a process answers on the socket or holds the storage folder.
2. It opens the backup with the key file and refuses a backup that cannot be read or whose schema is newer than the
   binary.
3. It renames the current database to `mirror.db.replaced-<time>` next to it and never deletes it. The audit log
   entries written after the backup are in that file.
4. It puts the backup in place and writes an audit log entry into it: the operating system user, the backup, and the
   name of the kept file.
5. A node of a cluster gets a new node id when it rejoins (`docs/concepts/06-architecture.md`).

### Audit export

`mirror audit export` reads the audit log through the running mirror. It answers "who pulled this version" without
the admin web UI and the admin API (issue #100).

| Flag | Filter |
|---|---|
| `--since <time>`, `--until <time>` | time range; `<time>` is RFC 3339 or a duration back from now, such as `24h` |
| `--mirror <name>`, `--package <name>`, `--version <version>` | one mirror, package, or version |
| `--user <name>`, `--token <id>` | one actor |
| `--kind pull`, `--kind change` | served files, or changes of state |

- The output for a person is one line per entry: time, actor, action, mirror, package, version, result.
- `--json` prints one entry per line in the schema of the audit stream of issue #93.
- The export streams: it needs no memory for the whole range.
- A token appears by its id and name, never by value.

## The terminal UI

`mirror tui` opens the terminal UI ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)). Whether `mirror`
with no arguments opens it on a terminal is [open decision 1](#1-mirror-with-no-arguments). It needs a terminal on
stdin and stdout; without one, or with `TERM=dumb`, it exits with 2 and names `mirror status`.

### Pages

| Key | Page | Shows | Action keys and their commands | Screen |
|---|---|---|---|---|
| `1` | Status | cluster block, load, storage, health | none | `docs/screens/tui-status.md` |
| `2` | Cluster | one row per node; the cluster port | defined with issue #110 | `docs/screens/tui-cluster.md` |
| `3` | Updates | running and newest version, the last and the next check | `c`: `mirror update check --now` | `docs/screens/tui-updates.md` |
| `4` | Database | size, schema, free disk; the newest backups | `b`: `mirror backup create` | `docs/screens/tui-database.md` |
| `5` | Certificates | the CA, the server certificate, files of the operator | `n`: `mirror certs renew` | `docs/screens/tui-certificates.md` |
| `?` | Help | the keys, commands, and terms of the page it was opened from | none | `docs/screens/tui-help.md` |

- Every action of the terminal UI is also a command, with the same call on the socket
  ([decision 0034](../decisions/0034-local-socket-for-commands.md)). A command can exist without a key.
- The cluster block is always on the status page. A single node is a cluster of one, with its row, its node list in
  the footer, and the cluster page.
- Installing an update and restoring a backup have no key: both stop or replace the process the terminal UI talks to.

### Keys

| Key | Does | Shown in the footer |
|---|---|---|
| `1` to `5` | page | always |
| left, right | the node whose state the page shows; another node is read over the cluster connection (issue #110) | only with more than one node |
| `?` | help for this page | always |
| `esc` | back from help or a dialog | in help and in a dialog |
| `q` | quit | always |
| a letter of the page | its action | on that page |

The footer lists only keys that act now. An action that destroys something or stops serving opens a dialog that names
the effect; `y` confirms, any other key cancels.

### Rules for every page

| Rule | Value |
|---|---|
| Content | keywords and numbers in aligned columns, no sentences; every label is a common word with a unit |
| Sections | a title, then rows at an indent of 3; at most 3 rows of at most 3 values each; a longer list ends with `and <n> more` |
| Notes | one right-aligned note per section title, such as `up 12 days` or `ready` |
| Signs | only next to a row that is wrong, in column 2: `x` for an error, `!` for a warning. The header names the worst state. |
| Color | never the only signal: every colored state also has a sign or a word |
| Frame | header with the pages and the state, a rule, the body, a rule, the footer |
| Width | the content is 80 columns wide and starts at the left; a wider terminal adds nothing to the right |
| Progress | a running job is one row with a bar and a percentage, no spinner |
| Errors | one line above the footer: what happened and the key or command that helps |

### Refresh and size

- The visible page asks the running mirror for its state every 2 seconds and draws only the lines that changed.
- A page is a function from state to lines. The drawing code compares the new lines with the lines on the screen.
- The size comes from [`golang.org/x/term`](https://pkg.go.dev/golang.org/x/term) (`GetSize`) at every refresh and on a
  resize signal where the system has one.
- 80 columns by 24 lines is the smallest size. Below it the terminal UI shows only the size it has and the size it
  needs. A taller terminal shows more rows of a list before `and <n> more`.
- At quit, and on a signal that ends the process, the terminal gets its old mode back (`term.Restore`).

### Colors by role

The terminal UI uses the 16 colors of the terminal, by role, on the default background. The terminal decides the
exact shade.

| Role | Color | Used for |
|---|---|---|
| text | default foreground | rows and values |
| title | bold | the name `mirror` and section titles |
| dim | bright black | rules, notes, footer keys |
| selected | inverse | the active page in the header, the node in the footer, the selected row |
| warning | yellow, with `!` | a row that needs a person soon |
| error | red, with `x` | a row that is wrong now, and the state in the header |

When the environment variable `NO_COLOR` is set and not empty, no color is written
([NO_COLOR](https://no-color.org/)). Bold and inverse stay, and the signs carry the state.

### Language

The terminal UI is in English and German, from the XLIFF files of the web UIs
([decision 0028](../decisions/0028-web-ui-languages.md), [decision 0035](../decisions/0035-terminal-ui-with-own-code.md)).
English is the source and the fallback.

- On Linux and macOS the language comes from the first set variable of `LC_ALL`, `LC_MESSAGES`, and `LANG`; on
  Windows from the display language of the user. `--lang en` or `--lang de` overrides it.
- Reason codes, versions, paths, names, and commands are never translated.
- The output of commands stays English.

### When mirror is not running

The terminal UI starts without the running mirror and shows one page: the socket path and why it gets no answer
(`docs/screens/tui-status.md`).

| Case | Shown | Then |
|---|---|---|
| No process answers | `x answer  none` | it tries again every 2 seconds and opens the status page when mirror answers |
| The socket cannot be opened | `x access  denied`, the folder, and the group | it does not try again; the operator needs the group |
| The server runs another version | both versions | it does not try again; restart the service or use the matching binary |
| mirror stops while a page is open | the same page, with the header `x not running` | as in the first row |

### Text from outside mirror

Package names, versions, upstream addresses, account names, node names, and messages of an upstream can hold control
sequences. Before such text is drawn, the terminal UI replaces every C0 and C1 control character, `DEL`, and the
characters that change the direction of text with `?`. A sequence in a package name cannot move the cursor, change
the title of the window, or hide a row. Only the drawing code of `tui` writes control sequences.

### Tests

- Every page has stored snapshots at 80x24, 120x40, and 200x60, with and without color.
- A test walks every page and checks: no line is wider than the terminal, no row is cut, every key in the footer acts,
  and every key that acts is in the footer.
- A test feeds names with escape sequences, bidirectional characters, and very long values to every page.
- `golang.org/x/term` gets its pin and license entry when the code arrives
  ([decision 0001](../decisions/0001-go-static-binary-few-dependencies.md)).

## Screens

| Screen | Content |
|---|---|
| [tui-status.md](../screens/tui-status.md) | status page: single node, a follower of three nodes, a node cut off from the majority, mirror not running, terminal too small |
| `docs/screens/tui-cluster.md` | cluster page (issue #110) |
| [tui-updates.md](../screens/tui-updates.md) | updates page |
| [tui-database.md](../screens/tui-database.md) | database and backups page |
| [tui-certificates.md](../screens/tui-certificates.md) | certificates page |
| [tui-help.md](../screens/tui-help.md) | help page |

The mockups use ASCII. Which characters the terminal UI draws is [open decision 4](#4-characters-on-the-screen).

## Open decisions

### 1. `mirror` with no arguments

| Option | Trade-off |
|---|---|
| a. Opens the terminal UI when stdin and stdout are terminals; otherwise prints the usage and exits with 2 | the shortest way in for an operator. A person who types `mirror` for the usage gets a full screen and leaves it with `q`. Scripts see no change: they have no terminal. |
| b. Always prints the usage and exits with 2; the terminal UI is only `mirror tui` | one behavior everywhere, as most command line programs do. One more word to type. |

Recommendation: a. The terminal UI only reads until a key acts, so opening it by mistake changes nothing.

### 2. The operating system user on Windows

| Option | Trade-off |
|---|---|
| a. Ask the socket for the process id of the peer, then read the account from the token of that process | the same entry as on Linux. No page of the official Winsock documentation that was checked describes such a call, and reading the token of a process of another account needs a right the service account may not have. Between the connect and the lookup the process can end and its id be reused. |
| b. A named pipe in place of the Unix domain socket on Windows. The server learns the client account from the pipe ([ImpersonateNamedPipeClient](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient)), and the pipe has its own ACL. | documented and exact. The service account needs the privilege `SeImpersonatePrivilege` (same page). A second transport for one system, and a change of [decision 0034](../decisions/0034-local-socket-for-commands.md), which needs a new record. |
| c. No account on Windows: the entry says `host` and the ACL of the folder is the only record of who could call | no extra code. After an incident the audit log cannot say which operator acted. |

Recommendation: test a on Windows 10 1803 and on a current Windows before code. If it does not give the account
reliably, b, with a new record. c only as the state until then.

### 3. Who may run reading commands

| Option | Trade-off |
|---|---|
| a. Only the members of the group, as for every other call | one rule, one folder. The state of the service (addresses, versions, alerts, the cluster) stays with the operators. |
| b. Any local account for status calls, through a second socket that is open to all | an account on a shared host can watch mirror. A second socket, and a second set of rights to check at the start. It tells an attacker on the host which version runs and when a node is out. |

Recommendation: a.

### 4. Characters on the screen

| Option | Trade-off |
|---|---|
| a. ASCII only: `-` for rules, `#` and `.` for bars, `x` and `!` as signs | works with every font, every code page, and every remote shell; the snapshots equal the mockups. Looks plainer. |
| b. Line and block characters of Unicode when the locale says UTF-8, ASCII otherwise | finer bars and rules. Two forms of every page to test, and a wrong locale gives broken lines over a remote shell. |

Recommendation: a.

### 5. Backups on a schedule

mirror writes a backup before a migration ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md))
and when `mirror backup create` runs. The status page shows the age of the newest backup.

| Option | Trade-off |
|---|---|
| a. The operating system runs `mirror backup create` on a schedule, as it runs `mirror update` for unattended updates ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)) | no timer in mirror; the installer can write the schedule. A host without it has no backups but the ones before migrations. |
| b. A setting in mirror, such as a time of day and a number of copies to keep | one place for the schedule, visible in `mirror config show`. One more job in the service, and the number of copies needs disk next to the database. |

Recommendation: a, with an alert when the newest backup is older than a set age (issue #109).
