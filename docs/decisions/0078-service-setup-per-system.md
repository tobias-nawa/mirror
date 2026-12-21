# 0078: The installer sets mirror up with the service manager of each system and one writable folder

## Context

`mirror install` sets mirror up as a service with least privilege ([decision 0009](0009-installer-subcommand.md)).
Each system has its own service manager, its own way to create an account, and its own way to limit a process. The
service must not be able to write outside its data folder, must not change its own config file or program, and must
start after one command on a fresh machine.

Alternatives considered:

| Choice | Options | Taken |
|---|---|---|
| Linux account | `useradd --system`; `systemd-sysusers` with a `sysusers.d` file; `DynamicUser=` in the unit | `useradd` |
| Linux limits | the sandbox settings of the unit; a container | the unit |
| Windows account | the virtual account `NT SERVICE\mirror`; a local user with a password; `LocalService` | the virtual account |
| Windows service | `golang.org/x/sys/windows/svc/mgr`; `sc.exe` | `svc/mgr` |
| macOS account | `dscl`; `sysadminctl` | `dscl` |
| Owner of the Windows folders | the virtual account, which needs `SeRestorePrivilege`; Administrators | Administrators |

## Decision

Decision: the installer writes a hardened systemd unit on Linux, a launchd daemon on macOS, and a service of the
service manager on Windows, each running as an account of its own that can write one data folder and nothing else,
because each system enforces its own limits and needs no further program or dependency.

| System | Account | Program | Config file and keys | Data, the only writable folder | Socket folder |
|---|---|---|---|---|---|
| Linux server | `mirror`, created with `useradd --system --user-group --no-create-home --shell <nologin>`; member of `mirror-operators` | `/usr/local/bin/mirror` | `/etc/mirror`: `mirror.toml` root:mirror-operators 0640, `database.key` and `blob.key` mirror 0600 | `/var/lib/mirror` 0700 | `/run/mirror` |
| Linux single user (`--user`) | the account that runs the installer; no root | `~/.local/bin/mirror` | `~/.config/mirror`, all 0600 | `~/.local/share/mirror` 0700 | `/run/user/<uid>/mirror` |
| macOS | the hidden user and group `_mirror`, id 200 to 400, created with `dscl`; member of `mirror-operators` | `/usr/local/bin/mirror` | `/Library/Application Support/mirror`, the same modes as Linux | `/Library/Application Support/mirror/data` 0700 | `/Library/Application Support/mirror/run` |
| Windows | `NT SERVICE\mirror`, the virtual account of the service, with an unrestricted service SID | `C:\Program Files\mirror\mirror.exe` | `C:\ProgramData\mirror`, owner Administrators; the service and `mirror-operators` read the folder and the config file, and only Administrators change them; the keys belong to SYSTEM, Administrators, and the service | `C:\ProgramData\mirror\data` | `C:\ProgramData\mirror\data\run`, created by `mirror serve` |

- Linux system unit. `Type=exec`, `User=mirror`, `StateDirectory=mirror` (0700), `RuntimeDirectory=mirror`
  (0750), `ReadWritePaths=/var/lib/mirror`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
  every `ProtectKernel*`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`,
  `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `RestrictNamespaces`, `RestrictRealtime`,
  `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service` without
  `@privileged @resources`, `SystemCallArchitectures=native`, an empty `CapabilityBoundingSet=` and
  `AmbientCapabilities=`, `NoNewPrivileges`, `RemoveIPC`, `KeyringMode=private`, `UMask=0077`
  ([systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)).
  `systemd-analyze security` rates it 1.2 of 10; what remains is the network, which mirror needs
  ([systemd-analyze(1)](https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html)).
- Every command reads the config file to find the socket, so the group `mirror-operators` reads it; the service
  account reads it as a member of that group.
- Left out on purpose: `DynamicUser=`, because its user id changes and a key file in `/etc/mirror` needs a fixed
  owner; `PrivateUsers=`, because it maps every group but the own one to `nobody`, and mirror gives the socket
  folder the group `mirror-operators`; `ProcSubset=pid`, because Go reads `/proc/sys/net/core/somaxconn`.
- Linux user unit. Only the settings that systemd applies with seccomp and prctl. The settings that need a mount
  namespace imply `PrivateUsers=` in a user service and fail where unprivileged user namespaces are off
  (systemd.exec(5), "Sandboxing"). The user service is as isolated as the account that runs it; the server mode is
  the one for a shared machine.
- Linux account. `useradd` exists on every distribution, also without systemd
  ([useradd(8)](https://man7.org/linux/man-pages/man8/useradd.8.html)); `usermod --append --groups` adds the group
  ([usermod(8)](https://man7.org/linux/man-pages/man8/usermod.8.html)). The installer asks before it creates an
  account, and needs `--yes` without a terminal. A user `mirror` in place must be a system account, with an id
  below 1000 (`UID_MIN`, [login.defs(5)](https://man7.org/linux/man-pages/man5/login.defs.5.html)) and a shell that
  refuses a login; the installer refuses any other.
- macOS. The property list sets `UserName`, `GroupName`, `InitGroups`, `RunAtLoad`, `KeepAlive` with
  `SuccessfulExit` false, and `Umask` 63, the decimal form of 077
  ([launchd.plist(5)](https://keith.github.io/xcode-man-pages/launchd.plist.5.html)). The installer loads it with
  `launchctl enable` and `launchctl bootstrap system`
  ([launchctl(1)](https://keith.github.io/xcode-man-pages/launchctl.1.html)). Every run first removes the daemon with
  `launchctl bootout`, so a daemon that an earlier run left loaded is loaded again from the file on disk; launchctl(1)
  names no exit code for a daemon that is not loaded, so the bootout may fail, and the bootstrap after it decides.
  A removal checks with `launchctl print` that the daemon is gone, and deletes nothing while it is loaded. The account is created with `dscl`
  ([dscl(1)](https://keith.github.io/xcode-man-pages/dscl.1.html)), hidden, without a password, shell, or home
  folder. macOS has no sandbox for a daemon that a configuration file could set; the account and the file modes are
  the limit.
- Windows. The service runs as the virtual account `NT SERVICE\mirror`, which has no password and only the rights
  the access lists give it ([CreateService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew),
  [service accounts](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/service-accounts)).
  The folders get their access list from the call that creates them, with inheritance from `C:\ProgramData` off, so
  no other account can place a file in them first; a key gets its list through the handle of the new file, never by
  name. Any account may create a folder in `C:\ProgramData`, also a junction, so the installer refuses a path in
  place that is a junction or a link or lies below one. Their owner is Administrators: the start of mirror accepts it
  ([decision 0025](0025-windows-acl-with-x-sys.md)), and an elevated administrator may set it without
  `SeRestorePrivilege` ([SetNamedSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setnamedsecurityinfow)).
  `mirror serve` reports to the service manager through `golang.org/x/sys/windows/svc`, which mirror already
  requires. It reports an exit code other than 0 as service specific, and the service restarts 5 seconds after a
  crash or such an end, three times a day
  ([SERVICE_FAILURE_ACTIONS_FLAG](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag)).
  Its error output goes to the event log Application, source `mirror`, which the installer registers with the
  messages of `EventCreate.exe` (`golang.org/x/sys/windows/svc/eventlog`). A service named `mirror` in place is
  kept only with the program, the arguments, the account, and the SID type of the installer.
- Every system. A dry run is the default. The installer copies the running program, writes the default config
  file with the paths of the table set, and creates both keys. It never overwrites a config file or a key, refuses a
  program or a service definition that differs from its own, and refuses a file or a folder in place that another
  account owns or may write, also a service definition with its own content; on Windows the service account may
  hold a right to change only the data folder and the keys. A key in place must have 32 bytes and
  belong to the service account alone. Programs run through `os/exec` with an absolute path, a fixed argument list, and a
  fixed environment, never through a shell.
- Removal. `mirror uninstall` stops the service and removes the service definition and the program. The config
  file, the keys, the data, and the accounts stay unless `--purge` is given and confirmed; the confirmation is asked
  for whenever a folder or an account is deleted. On Windows the installer also asks before it creates the group
  `mirror-operators`.

## Consequences

- The ports stay above 1024: the Linux unit has no capability, so a port below 1024 needs a reverse proxy.
- The installer is tested with a fake host for every step and every system, and below a temporary root on Linux and
  macOS. The steps that need root or an administrator are tested by hand on each system before a release.

## Status

Accepted.
