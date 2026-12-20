# 0047: The local socket learns the caller from the kernel, and on Windows it is a named pipe

## Context

Commands and the terminal UI reach the running mirror through a local socket
([decision 0034](0034-local-socket-for-commands.md)). Every change through it writes an audit log entry that names
the operating system account of the caller. That account must come from the kernel: a name that the client sends
can be anything.

- Linux has `SO_PEERCRED` on a Unix domain socket: user id, group id, and process id at the time of the connect
  ([unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)). The standard library reads it with
  `syscall.GetsockoptUcred`.
- macOS has `LOCAL_PEERCRED` and `LOCAL_PEERPID` at level `SOL_LOCAL`
  ([sys/un.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/un.h)). The standard library has no
  call for them; `golang.org/x/sys/unix` has `GetsockoptXucred` and `GetsockoptInt`.
- Windows has Unix domain sockets since Windows 10 version 1803, without ancillary data
  ([AF_UNIX comes to Windows](https://devblogs.microsoft.com/commandline/af_unix-comes-to-windows/)). The
  Microsoft documentation describes no way to learn the account of the peer.

Alternatives considered for Windows:

- A Unix domain socket and the process id of the peer through the control `SIO_AF_UNIX_GETPEERPID`, then the token
  of that process. The control is not described in the official documentation. Reading the token of a process of
  another account needs rights that a service account without privileges does not have, and between the connect and
  the lookup the process can end and its id be reused.
- A Unix domain socket and no account: the audit log names `local` only. After an incident it cannot say which
  operator acted.
- A named pipe. The server learns the client account with
  [ImpersonateNamedPipeClient](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient).
  At the identification level, which the client chooses with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`
  ([CreateFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)), this needs no
  `SeImpersonatePrivilege`, and the server cannot act as the client
  ([impersonation levels](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)). A pipe
  can be reached from other machines and has a default descriptor that lets `Everyone` read; both must be closed.

## Decision

Decision: the server reads the account of every caller of the local socket from the kernel: `SO_PEERCRED` on Linux,
`LOCAL_PEERCRED` on macOS, and on Windows the local socket is a named pipe whose server reads the account at the
identification level, because only these give an account that the caller cannot choose, without a privilege of the
service account and without a race on a process id.

- Linux and macOS keep the Unix domain socket of decision 0034 in a folder that only the service user and one group
  can open.
- On Windows the pipe gets a random name at each start, `FILE_FLAG_FIRST_PIPE_INSTANCE` on its first instance,
  `PIPE_REJECT_REMOTE_CLIENTS` on every instance, and a descriptor that names the service account as owner and grants
  read and write of data to `SYSTEM`, `Administrators`, and the group, one right at a time. The listener always keeps
  one free instance, so the name never lapses, and checks the owner and the access list of every new instance. A file
  in the socket folder, which only the service account can write, holds the name. The server opens the impersonated
  token with `OpenAsSelf`, which the identification level needs.
- The client opens the pipe at the identification level. On every system it checks the socket folder and its parents
  before it sends anything, and it knows the service user from a fixed source: on Linux and macOS the owner of the
  socket folder, whose parents only `root` or that owner can change; on Windows the virtual account
  `NT SERVICE\<service name>`, by default `NT SERVICE\mirror`, because any account may create a folder in
  `C:\ProgramData`. That narrow list applies to the socket folder; its parents follow the parent rule of the start,
  with the caller added. An owner equal to the caller is accepted.
- Without a configured socket folder the client trusts the default folder below its working directory only when the
  caller or `root` owns it, and otherwise names the owner and refuses.
- A call whose account cannot be read is refused.
- `golang.org/x/sys/unix` may be imported in files with the suffix `_darwin.go`, as `golang.org/x/sys/windows` may in
  files with the suffix `_windows.go` ([decision 0025](0025-windows-acl-with-x-sys.md)). Both are packages of the
  module `golang.org/x/sys`, which the build has already.

## Consequences

- The audit log names the account of the operator on every system.
- Windows has a second transport. Its listener lives in `internal/server` and its dialer in `internal/hostcall`, in
  files with the suffix `_windows.go`; the gate that allows one dial with the network `unix` in `internal/hostcall`
  also allows opening the pipe there.
- `golang.org/x/sys/windows` v0.50.0 has no function for `ImpersonateNamedPipeClient`; mirror calls it from
  `advapi32.dll` with the handle of the pipe as its only argument. Impersonation acts on a thread, so the goroutine is
  locked to its thread while it reads the account. A client that finds every instance busy tries again every 50
  milliseconds for up to 5 seconds instead of calling `WaitNamedPipe`.
- The pipe is opened with `FILE_FLAG_OVERLAPPED`, so `os.NewFile` gives it deadlines (Go 1.25 and later) and a stop
  can end the wait for a client.
- The details are in `docs/concepts/11-host-operation.md`. Each system gets tests: the account in the entry is the
  account of the caller, and a caller outside the group is refused by the system.

## Status

Accepted. The client waits for a free instance of the pipe with a retry loop, not with `WaitNamedPipe`:
`WaitNamedPipe` takes the pipe name as a pointer, and without package `unsafe` the pointer would be passed outside
the expression of the system call, where Go does not keep its target valid. The loop is in
`docs/concepts/11-host-operation.md` (Windows).
