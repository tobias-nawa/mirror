# Operation on the host

How the people who run the machine operate mirror on that machine: the commands, the terminal UI, and the local socket
through which both reach the running mirror.

Planned design: today `mirror serve`, `mirror config` with `reload`, `mirror version`, `mirror status`,
`mirror token`, `mirror audit export`, `mirror session`, `mirror alert`, `mirror cache show`, `mirror blocked list`,
`mirror install`, `mirror uninstall`, and the local socket exist; the other commands and the terminal UI do not. The
terms are defined in `docs/concepts/01-overview.md`. Screens are in `docs/screens/` (see [Screens](#screens)).

## Who does what

Three groups work with mirror. Each has its own way in, and no way is a back door to another.

| Group | Works with | Proves identity with | Does |
|---|---|---|---|
| Operators of the host | the commands and the terminal UI, through the local socket | the operating system account, as a member of the operator group | installs, starts, and stops mirror; writes and reloads the config file; reads the state of the service and the machine; backups, certificates, updates, cluster nodes |
| Admins | the admin web UI and the admin API, on the admin port | a login or an API token (`docs/concepts/05-roles-and-auth.md`) | policy, mirrors, exemptions, the audit log, alerts; users and tokens in the admin web UI, while the admin API only reads them (`docs/concepts/08-api.md`, issue #156) |
| Users and systems | the user web UI and the user API on the user port; package clients on the repository port | a login, an API token, or a pull token | read why a version is blocked, ask for an exemption, manage their own tokens, pull packages |

- One person can be in more than one group. The groups are ways in, not people.
- The local socket carries the calls of the admin API, and also the changes of users and tokens, which no API token
  may make ([decision 0034](../decisions/0034-local-socket-for-commands.md)). An operator can do on the host what an
  admin can do on the admin port, and the things in the next table.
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
| Install a new version of mirror | it runs with the rights of the person, never as a step of the service ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)) | `mirror update` ([updates](15-updates.md)) |
| Apply pending migrations when `database.migrate_at_start` is `false` | the database must not change under a running server ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)) | `mirror database migrate` (issue #103) |
| Take a node out of service before a stop | the load balancer must see the node go before it stops ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)) | `mirror drain` |
| Open the cluster port, add or remove a node, recover a cluster that lost its majority for good | a person decides these steps ([decision 0036](../decisions/0036-mirror-assigns-the-kinds-of-nodes.md), [decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) | `mirror cluster ...` (issue #110) |
| Read the CA key, the database key, the `node-id` file, and the `setup-code` file | they are files that only the service user can read | none: no command prints them. `mirror serve` logs the path of the setup code while no user exists. |
| Read the audit log when the admin web UI and the admin API are both off | no other way to see who pulled a version | `mirror audit export` |

## The local socket

Commands and the terminal UI reach the running mirror through a local socket on the same machine
([decision 0034](../decisions/0034-local-socket-for-commands.md)). On Linux and macOS it is a Unix domain socket
([net.UnixListener](https://pkg.go.dev/net#UnixListener)). On Windows it is a named pipe, because a named pipe tells
the server the account of the caller
([decision 0047](../decisions/0047-local-socket-names-the-caller-from-the-kernel.md)).
The serving process stays the only writer of the database, and no network port and no stored token is needed.

### Where it lives

The socket lives in the socket folder. Start settings name the folder, the group, and on Windows the service; the
[config reference](../use/config-reference.md#the-local-socket) lists them.

| Key | Type | Default | Allowed values | Change takes effect |
|---|---|---|---|---|
| `host.socket_dir` | path | not set: `mirror-data/run` below the working directory, as the other default paths | in the file, an absolute path only, so that the server and every command find the same folder whatever their working directory; a relative path is an error of `mirror config check` and stops the start. The installer writes the path of the table below. A folder that holds nothing but the socket and the lock file `mirror.lock`; the full path of the socket at most 100 bytes. | restart |
| `host.group` | string | not set | the name of a group of the operating system, or its number (Linux and macOS) or SID (Windows). Not set: only the service user can open the socket. | restart |
| `host.service` | string | `"mirror"` | Windows only: the name of the service, 1 to 64 letters, digits, and `-`. The service runs as `NT SERVICE\<name>`, and every command trusts that account. The installer writes the key when it installs a service under another name. | restart |

Without the key, `mirror serve` and the commands use `mirror-data/run` below their working directory; a command
started in another folder then finds no socket and says that mirror is not running. The client trusts that folder
only under a narrower rule ([Which socket the client trusts](#which-socket-the-client-trusts)).

| System | Socket | Socket folder the installer sets | Group the installer creates | Rights |
|---|---|---|---|---|
| Linux | `/run/mirror/mirror.sock` | `/run/mirror`, created by systemd at each start (`RuntimeDirectory=mirror`, `RuntimeDirectoryMode=0750`, [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)) | `mirror-operators` | folder: owner the service user, group `host.group`, mode 0750; socket: the same owner and group, mode 0660 |
| macOS | `/Library/Application Support/mirror/run/mirror.sock` | `/Library/Application Support/mirror/run`, created once by the installer | `mirror-operators` | the same as on Linux |
| Windows | the pipe `\\.\pipe\mirror-<32 hex digits>`, a new random name at each start; the file `pipe` in the socket folder holds the name | `C:\ProgramData\mirror\data\run`, created by `mirror serve` at its first start, in the data folder `C:\ProgramData\mirror\data`, which the installer creates; under another service name that name replaces `mirror` in the path; the installer refuses a folder that exists with an owner other than `SYSTEM`, `Administrators`, or the service account, with a list that lets another account change it, or with a junction or a link in its path ([decision 0078](../decisions/0078-service-setup-per-system.md)) | a local group `mirror-operators` | the data folder and `run`: an access list with inheritance from the parent off, full control for the service account, `SYSTEM`, and `Administrators`; `run` also read for `host.group`; owner of the data folder is `Administrators`, owner of `run` the service account `NT SERVICE\<host.service>`; `C:\ProgramData\mirror` is read only for the service; pipe: see [Windows](#windows) |

- Without `host.group` the folder has mode 0700 and the socket 0600; on Windows the group has no entry.
- On Windows the service runs as the virtual account `NT SERVICE\<service name>`, by default `NT SERVICE\mirror`. It
  needs no password and has no rights beyond what the access lists grant it
  ([service accounts](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts)).
  A second service under another name, for a second mirror on the same machine, gets its own account, its own
  folders, and its own `host.service`; neither service can open the folders of the other.
- Every command reads the same config file as `mirror serve`, from `--config` or `MIRROR_CONFIG`
  (`docs/concepts/07-configuration.md`), and so finds the same socket.
- The installer makes the service user a member of the group, so mirror can give the folder that group.
- `root` on Linux and macOS and an elevated member of `Administrators` on Windows pass the folder rights. They count
  as operators of the host.
- Reading calls, such as `mirror status`, need the group as every other call does. The state of the service
  (addresses, versions, alerts, the cluster) tells an attacker on the host which version runs and when a node is
  out, so it stays with the operators.

### Checks at the start

`mirror serve` opens the socket after the database and before the ports. A failed check stops the start with the path
and the reason.

| Check | Linux and macOS | Windows |
|---|---|---|
| Missing folder | mirror creates the last element of the path with mode 0700; a missing parent stops the start | mirror creates the last element of the path with the owner and the access list of the table above; a missing parent stops the start |
| Kind | the folder is a folder, not a symbolic link; a `mirror.sock` in it is a socket | the folder is a folder, not a link or a junction; `pipe` in it is a regular file |
| Owner | the folder belongs to the service user | the folder belongs to the service account |
| Rights | mirror sets the group to `host.group` and the mode to 0750 (0700 without a group) before it creates the socket, because systemd creates the folder anew at each start; a folder it cannot set stops the start | the access list names no account or group other than those of the table above; mirror does not change an existing list |
| Group | `host.group` resolves with [`user.LookupGroup`](https://pkg.go.dev/os/user#LookupGroup), or is a number | `host.group` resolves to a SID |
| Parents | every parent folder up to `/` belongs to `root` or to the service user, and none can be written by group or others; no part of the path is a symbolic link | every parent folder up to the drive belongs to `SYSTEM`, `Administrators`, `TrustedInstaller`, or the service account; no other account has `FILE_DELETE_CHILD`, `DELETE`, `WRITE_DAC`, or `WRITE_OWNER` on a parent, or `DELETE` on the socket folder |
| Path | the socket path is at most 100 bytes: `sun_path` holds 108 bytes on Linux ([unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)) and 104 on macOS ([sys/un.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/un.h)), each with the closing zero byte | none |
| Another mirror | mirror takes the lock file `mirror.lock` in the socket folder with `flock` (`LOCK_EX`, `LOCK_NB`) before it looks at an old socket, and holds it until it stops; a lock held by another process stops the start ([flock(2)](https://man7.org/linux/man-pages/man2/flock.2.html)). Then: a `mirror.sock` on which a process answers stops the start; a socket whose connect is refused (`ECONNREFUSED`) is removed; any other connect error counts as a process that answers. | mirror opens the lock file `mirror.lock` with no sharing and holds the handle until it stops; a file opened by another process (`ERROR_SHARING_VIOLATION`) stops the start, before the file `pipe` is written. The first pipe instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`; a name in use stops the start |

A symbolic link in the path stops the start with a message that names the link and its target, so the operator
can write the target in its place:

```text
mirror: socket folder /var/run/mirror: /var/run is a symbolic link to /run.
Set host.socket_dir to a path without links, such as /run/mirror.
```

On macOS a file can carry an access list (ACL) that grants rights its mode does not show. mirror cannot read it
without cgo, so on macOS the checks of the mode do not see such an entry on the socket folder or a parent. The
installer creates the folders without an access list; `ls -led <folder>` shows one, and `chmod -N <folder>` removes
it.

At a stop, mirror removes the socket and, on Windows, the file `pipe`, then releases the lock file. The lock file
stays in the folder: removing it would let a second start lock a new file while the first still holds the old one.

### Which socket the client trusts

A command may send a password and receives new tokens, so it checks the socket before it sends anything. It runs the
checks of the start on the folder and its parents (kind, owner, rights, parents) on all three systems, then:

| System | The service user is | The client refuses |
|---|---|---|
| Linux, macOS | the owner of the socket folder. Every parent belongs to `root` or to that owner and is writable by nobody else, so only `root` or that account placed the folder. | a socket file with another owner than the folder; a server whose account (`SO_PEERCRED` or `LOCAL_PEERCRED` of the connected socket) differs from the owner of the folder |
| Windows | the virtual account `NT SERVICE\<host.service>` (its SID from `LookupAccountName`), `SYSTEM`, or the account of the caller. Any account may create a folder in `C:\ProgramData`, so the owner alone proves nothing; a folder created by another account carries that account as owner. | a socket folder owned by any other account; a parent owned by an account other than `SYSTEM`, `Administrators`, `TrustedInstaller`, the service account, or the caller, which is the parent rule of the start with the caller added; a pipe whose owner differs from the owner of the socket folder |

- An owner equal to the caller is accepted on every system: the caller is then the service user, as a developer who
  runs `mirror serve` in a shell.
- Without `host.socket_dir` the folder is `mirror-data/run` below the working directory, and its parents are
  folders of users, such as a home folder. The client then accepts the folder only when it belongs to the caller or
  to `root` (on Windows the caller, `SYSTEM`, or `Administrators`), and the parents follow the rule of the table
  with the caller in place of the service user. Any other owner is refused:

  ```text
  mirror: the socket folder mirror-data/run belongs to alice, not to you or root.
  Set host.socket_dir in the config file, or run the command in the folder that holds mirror-data.
  ```

- A symbolic link in the path is refused with the message of the start.
- A refusal ends with exit code 1, names the folder and the account found, and sends nothing.

### Windows

The named pipe is created with [CreateNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea)
from `golang.org/x/sys/windows`:

| Setting | Value | Why |
|---|---|---|
| Name | `\\.\pipe\mirror-` and 16 bytes from `crypto/rand` in hex, new at each start | a local account cannot create the pipe first and so stop the start |
| Open mode | `PIPE_ACCESS_DUPLEX` and `FILE_FLAG_OVERLAPPED` on every instance; `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance only | the first instance fails when the name exists; a later instance with that flag would fail with `ERROR_ACCESS_DENIED` |
| Pipe mode | `PIPE_TYPE_BYTE`, `PIPE_READMODE_BYTE`, `PIPE_WAIT`, `PIPE_REJECT_REMOTE_CLIENTS` on every instance | the pipe answers no client from another machine |
| Instances | 17: up to 16 calls and one instance that waits for the next client | the limit of open connections below |
| Security descriptor | owner the service account; the service account full control; `SYSTEM`, `Administrators`, and `host.group` `FILE_READ_DATA`, `FILE_WRITE_DATA`, `FILE_READ_ATTRIBUTES`, `READ_CONTROL`, and `SYNCHRONIZE`; nothing for `Everyone`, the anonymous account, or the network | the default descriptor gives read access to `Everyone` and the anonymous account, and `FILE_GENERIC_WRITE` holds `FILE_CREATE_PIPE_INSTANCE`, so the rights are named one by one ([named pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)) |

The listener, in `internal/server`:

- It always keeps one free instance that waits for a client. When a client connects, it creates the next instance
  before it serves the connected one, so the name never has no instance and no other process can take it.
- When 17 instances exist, `CreateNamedPipe` fails with `ERROR_PIPE_BUSY` (the documentation names no code; a test
  checks it). The client of the 17th instance gets an end frame with the code `busy`. When that client closed its
  end, or after 1 second, the listener calls `DisconnectNamedPipe` and keeps the instance as the free one. A client
  that connected and closed before `ConnectNamedPipe` (`ERROR_NO_DATA`) leaves its instance the same way. The
  listener closes an instance only after a call, while the free instance exists, or at a stop. A disconnected
  instance takes a client only after the next `ConnectNamedPipe`; a client that comes earlier gets `ERROR_PIPE_BUSY`
  and tries again.
- It reads the owner and the access list of every new instance with `GetSecurityInfo`, before it calls
  `ConnectNamedPipe` on that instance. An owner other than the service account, or a list other than the one it set,
  closes every instance, logs the reason, and stops the local socket until the next start.
- An instance it cannot create, or one that fails this check, stops the local socket until the next start. The log
  line has the fixed category `local-socket` and the Windows error, and the alert [`local-socket-unavailable`](12-alerts-and-metrics.md#upkeep-and-capacity) (warning)
  stays raised until the next start. The ports keep serving.
- It waits for a client with `ConnectNamedPipe` and an `OVERLAPPED` with its own event, so a stop ends the wait with
  `CancelIoEx`. `ERROR_PIPE_CONNECTED` means a client connected before the call and counts as connected. Then it hands
  the handle to [`os.NewFile`](https://pkg.go.dev/os#NewFile): since Go 1.25 a handle opened with
  `FILE_FLAG_OVERLAPPED` gets the deadlines of `os.File` ([Go 1.25 release notes](https://go.dev/doc/go1.25#os)), which
  carry the time limits of [Calls on the socket](#calls-on-the-socket).

The client of the pipe, in `internal/hostcall`:

1. Reads the pipe name from the file `pipe` in the socket folder. The file is missing: mirror is not running. The
   file cannot be read: the account is not in the group.
2. Opens the pipe with [CreateFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew),
   the rights `FILE_READ_DATA`, `FILE_WRITE_DATA`, `FILE_READ_ATTRIBUTES`, `READ_CONTROL`, and `SYNCHRONIZE`, which
   are the rights the pipe gives `host.group`, `OPEN_EXISTING`, `FILE_FLAG_OVERLAPPED`, and
   `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. The server can then learn the account but cannot act as it
   ([impersonation levels](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)). On
   `ERROR_PIPE_BUSY`, when all 17 instances are in use, it tries again every 50 milliseconds. When 5 seconds have
   passed without a free instance, the command ends with `mirror is busy, try again` and exit code 1, the same as
   the code `busy`.
3. Runs the checks of [Which socket the client trusts](#which-socket-the-client-trusts). A process that created a pipe
   under that name gets no password or token from the command.

`golang.org/x/sys/windows` v0.50.0 has no `ImpersonateNamedPipeClient`. mirror loads it from `advapi32.dll` with
`windows.NewLazySystemDLL`; its only argument is the handle of the pipe.

### Who is calling

`server` reads the operating system account of the caller from the kernel, never from the call
(`docs/concepts/06-architecture.md`).

| System | How | Source |
|---|---|---|
| Linux | at accept: `SO_PEERCRED` gives the user id, group id, and process id that were in force at `connect`, through `syscall.GetsockoptUcred` of the standard library | [unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html), [syscall](https://pkg.go.dev/syscall?GOOS=linux#GetsockoptUcred) |
| macOS | at accept: `LOCAL_PEERCRED` at level `SOL_LOCAL` gives the effective user id and groups through `unix.GetsockoptXucred` of `golang.org/x/sys/unix`, and `LOCAL_PEERPID` the process id through `unix.GetsockoptInt` | [sys/un.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/un.h), [x/sys/unix](https://pkg.go.dev/golang.org/x/sys/unix?GOOS=darwin#GetsockoptXucred) |
| Windows | after the request is read: `ImpersonateNamedPipeClient` on a goroutine locked to its thread, `OpenThreadToken` with `TOKEN_QUERY` and `OpenAsSelf` true, `GetTokenUser` for the SID, then `RevertToSelf`. `GetNamedPipeClientProcessId` gives the process id. | [ImpersonateNamedPipeClient](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient), [OpenThreadToken](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openthreadtoken), [runtime.LockOSThread](https://pkg.go.dev/runtime#LockOSThread) |

- On Windows the server reads the request first, because the pipe impersonates the sender of the last message read.
  The identification level needs no `SeImpersonatePrivilege` (same page). At that level the thread cannot open its
  own token in its impersonated context, so `OpenAsSelf` makes the access check against the process. A client that
  asks for the anonymous level gets refused: its token cannot be opened. A thread whose `RevertToSelf` failed stays
  locked, so it ends with its goroutine and serves no other call.
- A call whose account cannot be read is refused, with the reason, and nothing runs.
- The name of the account: [`os/user`](https://pkg.go.dev/os/user) `LookupId` on Linux and macOS, `LookupAccount`
  of the SID on Windows (`DOMAIN\name`). Built without cgo, `os/user` reads `/etc/passwd` and `/etc/group` on Linux,
  so an account of a directory service may have no name there; on macOS it asks the system library, which knows the
  directory service.
- No call is refused because the name is unknown: the rights of the folder and the pipe decided who may connect.
  The account decides nothing about rights. Whoever can open the socket is an operator
  (`docs/concepts/05-roles-and-auth.md`).

### Calls on the socket

One connection carries one call. The format is internal and changes with the binary
([decision 0034](../decisions/0034-local-socket-for-commands.md)).

| Part | Rule |
|---|---|
| Frame | a length of 4 bytes, unsigned, big-endian, then that many bytes of one JSON object in UTF-8. A length of 0 is refused. |
| Request | one frame from the client: `{"protocol": 1, "version": "<version> (<commit>)", "call": "<name>", "args": {...}, "confirmed": false}` |
| Answer | zero or more frames `{"frame": "item", "item": {...}}` or `{"frame": "progress", "done": <n>, "total": <n>}`, then one frame `{"frame": "end", "exit": <code>, "error": {"code": "<code>", "message": "<text>"}}`. The server closes the connection after it. |
| Size | a request frame at most 64 KiB, an answer frame at most 1 MiB. The reader closes the connection at a larger length, before it reads the body. |
| Version | the server decodes the frame twice. The first pass reads only `protocol` and `version` and ignores every other field; these two fields keep their name and type in every release. A different value is refused with the code `version-mismatch`, and the message names both versions. This happens after a new binary is installed and before the service restarted. |
| JSON | the second pass decodes the whole request strictly: an unknown field, a field of the wrong type, and data after the object are refused (`json.Decoder.DisallowUnknownFields`). |
| Confirmation | a call that destroys something or stops serving runs only with `"confirmed": true`. The command sets it after the question or with `--yes`. |
| Time | the request must arrive within 5 seconds of the connect. While a call runs, the server sends a frame at least every 5 seconds; a client that gets no frame for 30 seconds ends with exit code 1. A write that the client does not read for 30 seconds closes the connection. A stop waits at most 10 seconds for the calls in progress, then closes their connections. |
| Connections | at most 16 calls at once. Another connect gets an end frame with the code `busy`. On Windows the 17th instance answers with `busy`; a client that finds no free instance tries again every 50 milliseconds for up to 5 seconds. |
| Secrets | a password travels in the request and a new token in an item frame. The server never logs `args` or an item; its log line names the call, the account, and the result. |

The calls are named after the operations of `service/admin`, such as `token.create`, `token.list`, `token.revoke`,
`config.reload`, and `status`. The error codes of the end frame:

| Code | Exit code | Meaning |
|---|---|---|
| `version-mismatch` | 1 | the command and the server come from different binaries |
| `bad-request` | 1 | the frame or the JSON breaks a rule of the table above |
| `unknown-call` | 1 | the server has no call of that name |
| `caller-unknown` | 1 | the account of the caller could not be read |
| `busy` | 1 | 16 connections are open |
| `invalid` | 1 | the operation refused the input, for example an unknown token id; the message names the value |
| `restart-needed` | 3 | `config.reload` only |
| `internal` | 1 | the operation failed; the message says what to do, and the log of the server has the cause |

### What goes to the audit log

| Call | Audit log entry |
|---|---|
| A call that changes agreed state or the node: a user, a token, a reload, a backup, a drain, a renewal, an acknowledged alert | always, in the same transaction as the change (`docs/concepts/06-architecture.md`) |
| A call that reads, such as `status`, `token.list`, or `audit.export`, and the refresh of the terminal UI | never, as a read in the admin web UI (`docs/screens/audit-log.md`) |
| A call that mirror refuses | never: nothing changed, and stderr has the reason |

| Field | Value |
|---|---|
| actor | `local:<name>`, or `local:<user id>` on Linux and macOS and `local:<SID>` on Windows when the name is unknown or breaks the text rules of the audit log (`audit.Local`) |
| port | `local` |
| notes | `uid` (Linux and macOS) or `sid` (Windows), and `pid`, on every entry; then the facts of the call |
| node | the node id from the file `node-id` next to the database, as on every entry |

On a node of a cluster the change goes to the leader through the cluster, as a write on the admin port does.

The kinds that exist (`internal/audit/kinds.go`) cover the users, the tokens (`token.create`, `token.rotate`,
`token.revoke`), `config.reload`, `alert.acknowledge`, `cache.evict`, `quarantine.delete`, `session.end`, and the
cluster port, and `storage.key-replace`, which the start writes for `mirror storage replace-key`. The calls of this
page add four kinds, each with a migration: `backup.create`, `backup.restore`, `certificate.renew`, and `node.drain`.

## Commands

### Rules for every command

- Results go to stdout, messages to stderr (`docs/concepts/07-configuration.md`). The output is English, also when the
  terminal UI shows German ([decision 0028](../decisions/0028-web-ui-languages.md)).
- `mirror` without arguments prints the usage and exits with 2, on a terminal and without one. The terminal UI is
  `mirror tui`.
- The output for a person is keywords and numbers in aligned columns. Its words are stable: a release adds a line or
  a column, and never renames one without a note in the release notes.
- `--json` prints one JSON object, or for a list one JSON object per line. Field names never change; a release only
  adds fields. The table says which commands have it.
- Text from outside mirror (package names, versions, upstream addresses, account names from OIDC, messages of an
  upstream) has its control characters replaced by `?` before it is written to a terminal. `--json` escapes them as
  JSON does.
- An action that destroys something or stops serving asks for confirmation on a terminal and needs `--yes` without
  one. The question names the effect: `restore backup 2026-12-18T03:00 over mirror.db? y/N`. A reload asks only when
  it stops serving something: it lists each stop on stderr, then asks `Reload? [y/N]`. The call names the stops that
  the operator confirmed, and the server refuses a reload that stops more.
- No command prints a secret, except the one command that creates it, once (`docs/concepts/05-roles-and-auth.md`).
- A command that needs the running mirror and gets no answer changes nothing. It never opens the database instead
  ([decision 0034](../decisions/0034-local-socket-for-commands.md)).

| Case | Message on stderr | Exit code |
|---|---|---|
| No socket, or no process answers on it; on Windows no file `pipe`, or no pipe of that name | `mirror is not running: no answer on /run/mirror/mirror.sock. Start it with the service manager or mirror serve.` | 5 |
| The folder or the socket cannot be opened | `cannot open /run/mirror/mirror.sock: permission denied. Ask for membership in the group mirror-operators, then log in again: a new group counts from the next login.` | 1 |
| The socket fails a check of [Which socket the client trusts](#which-socket-the-client-trusts) | `refused /run/mirror/mirror.sock: /run can be written by other accounts. Fix the rights of the folder.` | 1 |
| The server runs with another config file (`config reload` only) | `mirror on /run/mirror/mirror.sock runs with /etc/mirror/mirror.toml, not /etc/mirror/test.toml. Nothing changed.` | 1 |
| The server runs another version | `mirror 0.4.2 runs, this command is 0.4.1. Use the binary of the service, or restart the service.` | 1 |

The server answers `config.reload` with the absolute path of the file it was started with. The command compares it
with its own, both with symbolic links resolved, before the server changes anything.

### Exit codes

The codes 0 to 3 are those of `docs/concepts/07-configuration.md`. Codes 4 and 5 are added here.

| Code | Meaning |
|---|---|
| 0 | done; for a command that reports state, nothing needs a person |
| 1 | the command could not do what was asked, or the socket cannot be opened; stderr has the reason |
| 2 | wrong usage: unknown command or flag, or a missing argument |
| 3 | `mirror config reload` only: the file is valid, and a key that needs a restart has another value |
| 4 | done, and the state needs a person: an active alert, a newer version of mirror, or a certificate near its end. stdout says what. |
| 5 | mirror is not running: no process answers on the socket. Nothing changed. |

### The command list

"Running" says whether the command needs the running mirror. A command marked "no" reads or writes files with the
rights of the person who runs it; a file that only the service user can read needs that account.

| Command | Does | Running | Exit codes | Output | `--json` |
|---|---|---|---|---|---|
| `mirror serve` | starts mirror in the foreground; the service manager runs it. Writes `node-id` at the first start and `setup-code` while no user exists, next to the database; serves `/livez` and `/readyz` on the repository and user ports | no | 0 at a clean stop, 1 when the start fails | the log on stderr; the path and the fingerprint of the CA certificate at the start | no |
| `mirror status` | the state of this node: cluster, load, storage, health, active alerts | yes | 0, 1, 4, 5 | one line per row of the status page | yes |
| `mirror tui` | opens the terminal UI | no: it waits for mirror | 0 at quit, 2 without a terminal | the pages below | no |
| `mirror install [--user] [--apply] [--yes]` | sets mirror up as a service with an account of its own ([decision 0078](../decisions/0078-service-setup-per-system.md)); without `--apply` a dry run that changes nothing. Asks before it creates an account; `--yes` without a terminal. `--user`: a systemd user service on Linux, without root | no | 0, 1, 2 | every step, one per line, with the service definition | no |
| `mirror uninstall [--user] [--purge] [--apply] [--yes]` | stops the service and removes it and the program; the config file, the keys, the data, and the accounts stay. `--purge` deletes them too, after a question | no | 0, 1, 2 | every step, one per line | no |
| `mirror config init`, `check`, `ca` | write the default file, check the file, show the CA certificate (`docs/concepts/07-configuration.md`) | no | 0, 1, 2 | as 07 says | `check` |
| `mirror config show`, `reload` | the effective settings; apply a changed file (`docs/concepts/07-configuration.md`) | yes | 0, 1, 2, 3, 5 | as 07 says | `show` |
| `mirror user ...` | the accounts, as 07 says | yes | 0, 1, 2, 5 | one line that says what changed | `list` |
| `mirror token ...` | the tokens; see [Tokens](#tokens) | yes | 0, 1, 2, 5 | see there | `create`, `list` |
| `mirror backup create` | writes a backup of the database now; see [Backups](#backups) | yes | 0, 1, 5 | the name, the size, and the time of the backup | yes |
| `mirror backup list` | the backups with name, time, size, and reason | no: with the running mirror it asks the socket, without it reads the folder of the database | 0, 1 | one line per backup | yes |
| `mirror backup restore <name>` | replaces the database with a backup, with mirror stopped; see [Restore](#restore) | no: refuses while mirror runs | 0, 1, 2 | what it replaced and where it kept the old file | no |
| `mirror storage replace-key [--yes]` | writes a new key of encrypted blobs; the encrypted blobs are deleted and fetched again. See [Replace the key of encrypted blobs](#replace-the-key-of-encrypted-blobs) | no: refuses while mirror runs | 0, 1, 2 | the number of blobs it deleted | no |
| `mirror certs show` | the CA certificate and the server certificates of every port: mode, names, end of validity | yes | 0, 1, 4, 5 | one line per certificate | yes |
| `mirror certs new-ca [--yes]` | creates a new CA for the `tls.names` of the config file, deletes the old CA key, and keeps the old CA certificates in a folder `old-<time>` in `tls.ca_dir`; asks first, because every client must trust the new CA certificate; once a client trusts it, remove the old `ca.crt` from that client ([decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md)) | no: refuses while a mirror holds the lock on `tls.ca_dir`, which a running mirror does from start to stop | 0, 1, 2 | the path and the fingerprint of the new CA certificate, the folder of the old certificates, the step to remove the old `ca.crt` from clients | no |
| `mirror certs renew` | issues a new server certificate from the CA now, for the ports in the mode `mirror-ca`; clients keep the CA certificate | yes | 0, 1, 5 | the new end of validity | no |
| `mirror update check [--now]` | the result of the last check for a new version; `--now` asks the running mirror to check at once ([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)) | yes | 0, 1, 4, 5 | running version, newest version, its release date, the end of its cooldown | yes |
| `mirror update [--version <tag>] [--from <folder>] [--restore <backup>] [--apply] [--yes]` | planned: checks the signed release, installs it, restarts the service, and goes back to the old version when the new one does not start ([updates](15-updates.md#mirror-update)) | no | 0, 1, 2, 4 | every step, one per line | no |
| `mirror database status`, `migrate` | the state of the migrations; apply them (issue #103) | issue #103 | issue #103 | issue #103 | issue #103 |
| `mirror drain` | takes this node out of service and stops it: `/readyz` fails first, then the listeners close and the requests in progress finish. The steps and their settings are defined with cluster mode (issue #110). Asks first on a single node, where it stops every client. | yes | 0, 1, 2, 5 | the steps as they finish | no |
| `mirror cluster ...` | opens the cluster port, joins, removes, and shows nodes (issue #110) | yes | issue #110 | issue #110 | issue #110 |
| `mirror audit export` | the audit log, filtered; see [Audit export](#audit-export) | yes | 0, 1, 2, 5 | one line per entry | yes |

The work of issue #100 that is not a setting, for the case with the admin web UI and the admin API both off. All of
them need the running mirror, take `--json`, and end with the exit codes 0, 1, 2, or 5. The ones that change
something write an audit log entry.

| Command | Does |
|---|---|
| `mirror blocked list [--since <time>] [--mirror <name>] [--package <name>]` | the latest recorded block of each version from the audit log, the newest first, with its reason code (`docs/concepts/04-policy-model.md`) and time. It shows what requests were answered, not a fresh decision: a version blocked by its cooldown then may pass now. `--since` defaults to 7 days and goes back at most 90; the repeats of a version count once; at most 10,000 versions |
| `mirror cache show [--mirror <name>]` | the use of the cache per mirror against its limits (`docs/concepts/09-storage-and-cache.md`) |
| `mirror cache evict <mirror> <package> [<version>]` | evicts the blobs of a package or a version; the hash records stay |
| `mirror alert list`, `mirror alert ack <id>... --note <text>` | the active alerts; acknowledges alerts of events with a note ([decision 0051](../decisions/0051-alerts-are-acknowledged-by-a-person.md), [alerts](12-alerts-and-metrics.md#how-an-alert-ends)) |
| `mirror quarantine list`, `mirror quarantine delete <id>` | the quarantined files; deletes one, after confirmation |
| `mirror session list [--user <name>]`, `mirror session end <ref> [--yes]` | the login sessions by reference, never by value; ends one after confirmation, which logs its person out and writes `session.end` |

A deny entry needs no command: the file and `mirror config reload` put it in force.

### Tokens

The token commands of `docs/concepts/07-configuration.md`, through the socket. The caller is an operator of the
host, which may create, list, rotate, and revoke machine tokens and list and revoke every other token
(`auth.Allow`). No command creates a personal token: a personal token is created by its owner after a login.

- A machine token belongs to no user. Its creator is recorded with it as `created_by`, from the actor of the call:
  `local:<name>` for a command, `user:<id>` for an admin. The list shows it as the owner `machine` with
  `created by local:<name>`. Every operator and every admin can revoke it.
- A request made with a machine token is a request of that token, with the actor `token:<id>`, limited to its
  scopes. The creator lends it no rights (`docs/concepts/05-roles-and-auth.md`).
- `CreateToken`, `RotateToken`, and `RevokeToken` of `auth.Manager` append their audit log entry through
  `Agreed.AuditLog` in the transaction that writes the token, so no token changes without its entry
  ([decision 0027](../decisions/0027-audit-log-in-the-database.md)). The command passes the actor with
  `auth.Actor.From`, whose origin notes `uid` or `sid` and `pid` go first on every entry; a change without them is
  refused. A revocation also writes a `token.revoke` entry for each token in the overlap of its rotation, with the
  note `revoked_with`.

| Command | Call | Prints | Audit log entry |
|---|---|---|---|
| `mirror token create --kind pull --name <name> [--mirror <name>]... [--expires <duration>]` | `token.create` | the token on stdout, one line, and nothing else there; `created <id>, expires <date>` on stderr. With `--json`, one object with `id`, `name`, `kind`, `mirrors`, `expires`, and `token` on stdout. | `token.create`, with the id, name, kind, mirrors, and expiry as notes |
| `mirror token create --kind api --name <name> --scope <scope>... [--expires <duration>]` | `token.create` | as above, with `scopes` | as above, with the scopes |
| `mirror token rotate <id>` | `token.rotate` | the new token on stdout, as `create`. Exit code 1 for a personal token: only its owner rotates it. | `token.rotate`, with both ids |
| `mirror token list` | `token.list` | one line per token, also expired, revoked, and rotated ones: id, name, kind, owner (`machine` or the user name), created by (`local:<name>`, or for `user:<id>` the user name), scopes, mirrors, created, expires, last used, state (`active`, `expired`, `revoked`, `rotated`) | none |
| `mirror token revoke <id> [--yes]` | `token.revoke`, with `"confirmed": true` | on a terminal first the question `Revoke token <id>? Builds that use it stop. [y/N]` on stderr, and only `y` goes on; `--yes` skips the question; without a terminal and without `--yes`, exit code 1 and nothing changes. Then `revoked <id>`; for a token that is revoked already, `revoked <id> on <date>`, exit code 0, and no entry | `token.revoke` |

- The list shows a stored `user:<id>` as the current name of that user; the record keeps the id, so a renamed user
  stays the creator. With `--json` the object has both, `created_by` and `created_by_name`, and the other fields
  have the names of the `Token` schema of the admin API (`api/openapi.yaml`).
- The node does not record the last use of a token yet: the list shows `unknown`, and `--json` leaves out
  `last_used_at`.
- `<duration>` has the form of the config file (`"90d"`, `"12h"`) and must be at most `auth.token_max_expiry`;
  without it the token expires after `auth.token_expiry` ([config reference](../use/config-reference.md)).
- A mirror that does not exist, an unknown scope, a scope that no token may hold, and a name that breaks the rules of
  `docs/concepts/05-roles-and-auth.md` are refused with exit code 1 and the value in the message. A lifetime is
  named in the form of the config file, such as `400d` or `30h`.
- A revocation destroys a credential, so the server refuses `token.revoke` without `"confirmed": true`. Only a
  terminal is asked; the null device and a pipe are not terminals.
- An argument that may be a token (`mirror_pull_`, `mirror_api_`, or 32 hex digits in a row, as in the secret of a
  token) is refused with exit code 1 before anything else, and no message repeats it. A wrong token id and a wrong
  value of a switch such as `--yes` are not repeated either.
- The token is written once, to stdout, and never to stderr, the log, or the audit log. stdout that is a terminal
  gets the token and a line break; a pipe gets the same.

### Status

`mirror status` prints the rows of the status page of the terminal UI, with the same words:

```text
node        mirror-1
node id     5f0c8e1a9b2d4c7e8f1a2b3c4d5e6f70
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

- `node` is the host name of the machine; `node id` is the content of the file `node-id`.
- With exit code 4 the lines that need a person come first, each with the alert code.
- With exit code 5 it prints `not running` and the socket path.

### Backups

mirror writes a backup of the database on a schedule, before a migration, and when `mirror backup create` runs
([decision 0048](../decisions/0048-scheduled-backups-of-the-database.md)). Every backup is written through the
encrypting layer of the database, so it is encrypted with the same key and needs the key file to be read.

| Planned key | Type | Default | Allowed values | Change takes effect |
|---|---|---|---|---|
| `database.backup_interval` | duration | `"1d"` | `"1h"` to `"7d"`; `"0"` turns the scheduled backup off | reload |
| `database.backups_kept` | integer | `7` | 1 to 100 | reload |

- A backup is the file `<database file>.<reason>.<time>.backup` next to the database, with `<reason>` `scheduled`,
  `command`, or `schema-<n>` and the time in UTC as `20060102T150405.000000000Z`. The backups before a migration
  have this form today (`internal/store`).
- The scheduled and the command backups together keep `database.backups_kept`; the oldest goes first. The backups
  before a migration are kept apart, 3 of them (issue #103).
- The first scheduled backup runs one interval after the start, then every interval. A node of a cluster backs up
  its own database.
- A backup is refused, with the alert [`backup-failed`](12-alerts-and-metrics.md#upkeep-and-capacity), when the volume has less free space than twice the size of the
  database.
- The alert [`backup-old`](12-alerts-and-metrics.md#upkeep-and-capacity) is raised when the newest scheduled or command backup is older than twice
  `database.backup_interval`. With the interval `"0"` there is no such alert, and the status page shows `backup off`.
- The backups lie on the same volume as the database. They are a way back after a failed upgrade, a broken database,
  or a wrong change; a copy on another machine is the task of the operator. The key file belongs in a different place
  than the copy.

#### A backup next to the writes

The database runs with `journal_mode=DELETE` and a busy timeout of 5 seconds (`internal/store`). A copy that holds
the read lock for its whole run would make every write wait, and a write that waits 5 seconds fails. A write must
never fail because of a backup.

- The backup before a migration keeps `VACUUM INTO`: it runs at the start, before any port opens, with no other
  writer.
- The scheduled and the command backups use the online backup API of SQLite
  ([sqlite3_backup_step](https://www.sqlite.org/c3ref/backup_finish.html)), which `modernc.org/sqlite` offers as
  `NewBackup`, `Backup.Step`, and `Backup.Finish` on its connection, reached through `sql.Conn.Raw`. The target is
  a file `<backup name>.tmp`, created private, opened through the encrypting layer with the same key.
- Each step copies 256 pages (1 MiB at the default page size of 4096 bytes) and holds the shared lock of the source
  only for that step (same page). After each step the backup waits 10 ms, so a waiting write gets the lock.
- A write on another connection makes SQLite start the backup over at the next step; a write on the connection of
  the backup updates the copy as well (same page). So while a backup runs, the store sends every write through the
  connection of the backup, and a mutex lets a write and a step take turns. A write then waits for one step at most,
  never for the busy timeout. Only one write runs at a time in any case (`_txlock=immediate`).
- A step that returns `SQLITE_BUSY` or `SQLITE_LOCKED` is tried again after the pause. A backup that has not finished
  after 1 hour stops, removes its `.tmp` file, and raises [`backup-failed`](12-alerts-and-metrics.md#upkeep-and-capacity); the writes are not touched.
- At the end: `Finish`, sync the file, rename it to its name, sync the folder.
- A `<backup name>.tmp` file left by a crash is removed at the next start, before the database opens. The count of
  `database.backups_kept` and the removal of the oldest backup see only names that end in `.backup`, never a `.tmp`
  file.
- Test: a database of 2 GiB, and a writer that appends 200 audit log entries per second during a backup. No write
  fails, no write waits longer than 1 second, the backup finishes, and it opens with the key, passes
  `PRAGMA integrity_check`, and holds every entry that was committed before `Finish`.

### Restore

`mirror backup restore <name>` is the way back after a failed upgrade
([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)).

It is the one command that opens a database file itself, because a node that cannot start must still be
restorable ([decision 0048](../decisions/0048-scheduled-backups-of-the-database.md)). It opens only the backup,
read-only, and only while it holds the storage lock.

1. It runs as the service user, or as `root` or an Administrator; any other account is refused. As `root` it gives
   every file it creates the owner of the folder of the database (`os.Chown`) and mode 0600 before it writes to it; a
   failed chown stops it. On Windows a file it creates gets the access list of that folder, as every file of
   `fileperm.Create` does.
2. It takes the storage lock that `mirror serve` holds for its whole run: the file `layout-version` in the storage
   folder, locked with `flock(LOCK_EX|LOCK_NB)` on Linux and macOS and opened with share mode 0 on Windows
   (`internal/blob`). A lock that is held means mirror runs: exit code 1. It keeps the lock until it ends, so mirror
   cannot start during a restore.
3. It refuses a name that `mirror backup list` does not show. It opens the backup read-only through the encrypting
   layer with the key file and reads its schema version from the table of applied migrations. A backup that the key
   does not open, or whose schema is newer than the binary, is refused.
4. It removes a `<database file>.restore.tmp` left by an earlier run, copies the backup to that name, and syncs it.
5. It writes the file `restored`, mode 0600: the backup, the name of the kept file, the time, and the operating system
   account of the caller. It syncs the file and the folder.
6. It renames the current database to `<database file>.replaced.<time>`, and a `<database file>-journal` with it to
   `<database file>.replaced.<time>-journal`: a journal next to the restored database would be rolled into it. It
   never deletes them. The audit log entries written after the backup are in that file.
7. It renames the `.tmp` file to the database file and syncs the folder.

At the next start, `mirror serve` reads `restored`, writes the entry `backup.restore` with that account, and removes
the file. A `restored` file that cannot be read stops the start. A `.restore.tmp` file, or a `restored` file without a
database file, means the restore did not finish, and the start stops. The message names the backup when `restored`
names it:

```text
a restore did not finish: mirror.db.restore.tmp exists. Run mirror backup restore <backup> again.
```

A node of a cluster gets a new node id when it rejoins (`docs/concepts/06-architecture.md`).

### Replace the key of encrypted blobs

`mirror storage replace-key` is the way out when `blob.key` is lost or leaked
([decision 0072](../decisions/0072-chunk-format-of-encrypted-blobs.md)). A start without the key, or with a key
that does not belong to the storage folder, is refused, and its message names this command. Like a restore, the
command works with mirror stopped, because the running mirror holds the key in memory.

1. It refuses a storage folder that another account owns or that others can open, and names the folder: run it as
   the service user, so the new key file belongs to that account.
2. On a terminal it asks `Replace <key file> for the storage folder <folder>? Every encrypted blob is deleted and
   fetched again from its upstream. [y/N]`, and only `y` goes on. `--yes` skips the question; without a terminal
   and without `--yes`, exit code 1 and nothing changes.
3. It takes the storage lock that `mirror serve` holds, as a restore does. A lock that is held means mirror runs:
   exit code 1, and nothing changes.
4. It writes the file `key-replaced` in the storage folder, mode 0600: a random run id, the time, the operating
   system account of the caller, and that the run has not finished.
5. It writes a new key to a synced temp file and renames it over `blob.key`.
6. It deletes every blob in the encrypted format that does not open with the new key, and syncs its folder. A plain
   blob stays. The next request for the file fetches it again, and it must match its hash record. The old ciphertext
   does not go to quarantine: a leaked key must not open the files in a later backup.
7. It writes `key-replaced` again with the number of deleted blobs, the key id of the new key, and that the run
   finished; then the key id into the storage folder.

It prints `replaced blob.key; deleted <n> encrypted blobs, mirror fetches them again`.

A run that stops half way leaves a key id that does not match the new key, so mirror refuses to start until a new
run finishes. The new run keeps the run id, the time, and the account of the first and adds its count. A run that
stopped after its last record and before the key id is finished by the next run, which writes the key id of the
new key. Any other run after a finished one that no start has logged yet is refused: start mirror once, then run the
command again.

At the next start, `mirror serve` reads `key-replaced`. When its key id is the key id of the storage folder, it
writes the entry `storage.key-replace` with that account and the notes `run`, `replaced` (the time), and `removed`,
and removes the file after the entry is committed. A run id that an entry names already gets no second entry. A
record whose key id is another one took no effect: the start logs why, writes no entry, and removes the file. A
`key-replaced` file that is a link, not a regular file, not of its fixed size, or not in its format stops the start
and the command with:

```text
the record of a key replacement is damaged. Remove the file key-replaced from the storage folder, or restore it from
the backup
```

### Audit export

`mirror audit export` reads the audit log through the running mirror. It answers "who pulled this version" without
the admin web UI and the admin API (issue #100).

| Flag | Filter |
|---|---|
| `--since <time>`, `--until <time>` | time range; `<time>` is RFC 3339 or a duration back from now, such as `24h` |
| `--mirror <name>`, `--package <name>`, `--version <version>` | one mirror, package, or version |
| `--user <name>`, `--token <id>` | one actor: a user with the personal tokens of the user, or one token; not both |
| `--kind pull`, `--kind change`, `--kind <kind>` | files handed out (`package.serve`, `package.first-download`, and `quarantine.download`, the riskiest pull), changes of state (every kind except a pull, a block, and a login or logout), or one kind |

- The output for a person is one line per entry, the oldest first: time, actor, action, mirror, package, version,
  result. The result is the reason code, or the code that a dry run did not apply. The number of entries goes to
  stderr.
- `--json` prints one entry per line in the form of the JSON Lines export of the audit log, then the head of every
  node, so `mirror audit export --json` is an export that a chain check takes (`internal/audit`,
  `docs/screens/audit-log.md`).
- A wrong flag or a time that is neither RFC 3339 nor a duration ends with 2. A filter that the server refuses, such
  as an unknown user or a version pattern, ends with 1; the message never repeats the value. A time is in the years
  1 to 9999.
- An export that fails on the way, such as on a database error, ends with 1 after the lines it printed so far. It
  prints no head lines then, so a partial `--json` output is not taken for a whole export.
- The export streams: one item frame per entry, so it needs no memory for the whole range.
- A token appears by its id and name, never by value. Reading writes no audit log entry.

## The terminal UI

`mirror tui` opens the terminal UI ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)). It needs a
terminal on stdin and stdout; without one, or with `TERM=dumb`, it exits with 2 and names `mirror status`.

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
| Characters | the frame, rules, bars, and signs are ASCII: `-` for rules, `#` and `.` for bars, `x` and `!` as signs. They look the same in every font, code page, and remote shell, and the snapshots equal the mockups. |

### Refresh and size

- The visible page asks the running mirror for its state every 2 seconds, one connection per refresh, and draws only
  the lines that changed.
- A page is a function from state to lines. The drawing code compares the new lines with the lines on the screen.
- The size comes from [`golang.org/x/term`](https://pkg.go.dev/golang.org/x/term) (`GetSize`) at every refresh and on
  `SIGWINCH` on Linux and macOS.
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
([decision 0028](../decisions/0028-web-ui-languages.md),
[decision 0035](../decisions/0035-terminal-ui-with-own-code.md)). English is the source and the fallback.

- `--lang en` or `--lang de` sets the language.
- Without it, on Linux and macOS, the first set variable of `LC_ALL`, `LC_MESSAGES`, and `LANG` counts. Its part
  before `_`, `.`, or `@` is the language: `de` is German, every other value, `C`, and `POSIX` are English. German
  needs the codeset `UTF-8` or `utf8` in that variable, because German text has letters outside ASCII; with another
  codeset the terminal UI is English. `de_DE.UTF-8` gives German, `de_DE.ISO-8859-1` English.
- On Windows the first entry of the preferred UI languages of the user (`GetUserPreferredUILanguages`) counts.
  Text goes to the console as UTF-16, so every language is drawn.
- With a codeset other than UTF-8, a character outside ASCII in text from outside mirror is drawn as `?`.
- Reason codes, versions, paths, names, and commands are never translated. The output of commands stays English.

### When mirror is not running

The terminal UI starts without the running mirror and shows one page: the socket path and why it gets no answer
(`docs/screens/tui-status.md`).

| Case | Shown | Then |
|---|---|---|
| No process answers | `x answer  none` | it tries again every 2 seconds and opens the status page when mirror answers |
| The socket cannot be opened | `x access  denied`, the folder, and the group | it does not try again; the operator needs the group |
| The folder or the pipe fails the check of the client | `x socket  refused` and the reason | it does not try again |
| The server runs another version | both versions | it does not try again; restart the service or use the matching binary |
| mirror stops while a page is open | the same page, with the header `x not running` | as in the first row |

### Text from outside mirror

Package names, versions, upstream addresses, account names, node names, and messages of an upstream can hold control
sequences. Before such text is drawn, the terminal UI replaces every C0 and C1 control character, `DEL`, and the
characters that change the direction of text with `?`: the characters that `safetext.IsControl` names. A sequence in
a package name cannot move the cursor, change the title of the window, or hide a row. Only the drawing code of `tui`
writes control sequences.

### Tests

- Every page has stored snapshots at 80x24, 120x40, and 200x60, with and without color, in English and German.
- A test walks every page and checks: no line is wider than the terminal, no row is cut, every key in the footer acts,
  and every key that acts is in the footer.
- A test feeds names with escape sequences, bidirectional characters, and very long values to every page.
- The socket has tests on each system: a caller outside the group is refused by the system, the account in the audit
  log entry is the account of the caller, a frame over the limit closes the connection, and another version is
  refused. On Windows also: a pipe of another owner under the name of the file `pipe` is refused by the client.
- `golang.org/x/term` gets its pin and license entry when the code arrives
  ([decision 0001](../decisions/0001-go-static-binary-few-dependencies.md)).

## Screens

| Screen | Content |
|---|---|
| [tui-status.md](../screens/tui-status.md) | status page: single node, a follower of three nodes, a node cut off from the majority, mirror not running, no access, terminal too small |
| `docs/screens/tui-cluster.md` | cluster page (issue #110) |
| [tui-updates.md](../screens/tui-updates.md) | updates page |
| [tui-database.md](../screens/tui-database.md) | database and backups page |
| [tui-certificates.md](../screens/tui-certificates.md) | certificates page |
| [tui-help.md](../screens/tui-help.md) | help page |
