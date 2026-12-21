# Updates of mirror

How an installed mirror learns of a new version and how a person moves it there and back. The install scripts and
mirror check a release the same way. Built: the checks (`internal/release`), the daily check, and `mirror update`.
Not built yet: the release keys and the timestamp job (issue #46), so every check fails closed with "no key built
in"; the restore of a backup on the way back and with `--restore` (issue #103); the cluster rule (issue #110). It
relies on
the signed releases of issue #46, the migrations of [decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md),
the installer of issue #273, the install scripts of issue #266, and
[decision 0083](../decisions/0083-one-signed-manifest-and-an-online-timestamp.md).

```sh
mirror update check            # what the running mirror found at its last daily check
sudo mirror update             # show the steps, ask, install the newest release, restart, check, or go back
sudo mirror update --from DIR  # the same from a folder, without internet access
```

The running service reports; a person installs
([decision 0031](../decisions/0031-updates-are-installed-by-a-person.md)). For unattended updates the operating
system runs `mirror update --apply --yes` on a schedule; it installs nothing while the newest release is unknown.

## The parts

| Part | Who runs it | Rights | Changes |
|---|---|---|---|
| Daily check | `mirror serve` | the service account | its own database: the newest release it saw, and an alert |
| `mirror update` | a person, or a schedule of the operating system | root or an Administrator; the user for an installation with `--user` | the program, the service definition, the restart; the way back on a failed start |
| `install.sh`, `install.ps1` | a person, on a new machine | the same as `mirror install` | the first installation (issue #266) |
| Release | the maintainer, offline, with the release key | the release key | the files of one release (issue #46) |
| Timestamp | a scheduled job of the release workflow, once a day | the timestamp key | `release-timestamp` of the newest release |

## The release files

Every release, also a release candidate, publishes these files in the folder of its tag:

| File | Content | Signed by |
|---|---|---|
| `release-manifest` | the version, the sequence number, the schema of the database, and the size and SHA-256 of every other file | the release key, offline, once |
| `release-manifest.sig` | an SSH signature of `release-manifest` in the namespace `mirror-release` | |
| `release-timestamp` | the newest sequence number, the SHA-256 of its manifest, and an expiry 7 days ahead | the timestamp key, online, every day |
| `release-timestamp.sig` | an SSH signature of `release-timestamp` in the namespace `mirror-release-timestamp` | |
| `mirror_<version>_<os>_<arch>`, `.exe` on Windows | the program, one per system: `linux`, `darwin`, `windows` with `amd64`, `arm64` | through the manifest |
| `install.sh`, `install.ps1` | the install scripts | through the manifest |

- The manifest is the only file that vouches for other files. The install scripts and `mirror update` read the same
  manifest and check the same signature.
- The install scripts download over HTTPS only, accept a redirect only to the release host or to
  `release-assets.githubusercontent.com` (see [The daily check](#the-daily-check)), and count the bytes as they
  arrive: a file stops one byte past its limit, also when the server sends no size.
- The timestamp says only which manifest is the newest, and until when. A stolen timestamp key can keep an
  installation on an old release for as long as it signs, and cannot make it install a file.
- The scheduled job signs a new timestamp for the release that `latest` points to; a release candidate has no
  timestamp.

## The release manifest

A text file of lines `<key> <value>`, ASCII, LF line ends, in this order, with no empty line and no comment:

```text
mirror-release-manifest 1
version v0.4.2
channel stable
sequence 17
published 2026-12-14T09:00:00Z
schema 23
file mirror_v0.4.2_linux_amd64 21734912 4f1c...e9a0
file mirror_v0.4.2_windows_amd64.exe 22118400 a80d...31c7
file install.sh 7311 0b6e...d412
```

| Line | Value | Rule |
|---|---|---|
| `mirror-release-manifest` | the format version, `1` | another number is refused |
| `version` | the tag of the release | `v<major>.<minor>.<patch>`, with `-rc.<n>` for a release candidate |
| `channel` | `stable` or `candidate` | `candidate` exactly when the version has `-rc.<n>` |
| `sequence` | a whole number, 1 to 2^63 - 1 | one counter for every manifest the release keys sign; each one gets a higher number |
| `published` | the release date, UTC, `YYYY-MM-DDTHH:MM:SSZ` | the start of the cooldown |
| `schema` | the number of the last migration of the database in this release (issue #103) | 0 or more |
| `revoke` | the key id of a release key, optional, at most 2 lines | see [Keys](#keys) |
| `file` | name, size in bytes, SHA-256 in lowercase hex | 1 to 32 lines; names `[a-z0-9._-]`, no `/`, unique; size 1 to 256 MiB |

- The manifest has no expiry, so the release key signs it once, offline. Freshness comes from the timestamp.
- A parser that finds any other line, a missing line, a second line of one key, a space too many, or a value out of
  range refuses the whole file. The size limit comes first: at most 64 KiB for the manifest and 4 KiB for each other
  signed text file and each signature.
- The binary carries the sequence number of its own release, set at build time like the version
  (`-X main.sequence=<n>`), so the build stays reproducible.

## The release timestamp

```text
mirror-release-timestamp 1
sequence 17
manifest 9b2e...77f0
issued 2026-12-21T04:00:00Z
expires 2026-12-28T04:00:00Z
```

| Line | Value | Rule |
|---|---|---|
| `mirror-release-timestamp` | the format version, `1` | another number is refused |
| `sequence` | the sequence number of the newest manifest | equal to the `sequence` of the manifest it names |
| `manifest` | the SHA-256 of that `release-manifest`, lowercase hex | equal to the hash of the manifest that was fetched |
| `issued`, `expires` | UTC, `YYYY-MM-DDTHH:MM:SSZ` | `expires` after `issued`, at most 7 days later |

The dates have one fixed form, so the install scripts compare them as text with the output of
`date -u +%Y-%m-%dT%H:%M:%SZ`.

## The signature

Both files carry an SSH signature (SSHSIG) as `ssh-keygen -Y sign -n <namespace>` writes it
([PROTOCOL.sshsig](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig)). mirror checks it with
the standard library of Go only. The install scripts run steps 1 and 2 themselves, then `ssh-keygen -Y verify`, because
`ssh-keygen` accepts more: spaces in the base64, a reserved field with bytes, and the hash `sha256`.

1. Read the armor: the line `-----BEGIN SSH SIGNATURE-----`, base64 lines of at most 76 characters, the line
   `-----END SSH SIGNATURE-----`, each line ending in LF. A line with any other character, a CR included, ends the
   check, because `encoding/base64` skips CR and LF. Then decode with `encoding/base64`.
2. Read the blob, each `string` a 4-byte big-endian length and its bytes
   ([RFC 4251, section 5](https://www.rfc-editor.org/rfc/rfc4251#section-5)): the 6 bytes `SSHSIG`, a `uint32`
   version that must be 1, `string` public key, `string` namespace that must be the namespace of the file,
   `string` reserved, `string` hash algorithm that must be `sha512` (the default of `ssh-keygen`, `HASHALG_DEFAULT`
   in `sshsig.c`), `string` signature. No byte may follow.
3. Compare the public key, byte for byte, with the keys inside the binary for that namespace. A key that is not one
   of them, or a revoked one, ends the check.
4. Build the signed data: the 6 bytes `SSHSIG`, then as `string` the namespace, the reserved field, `sha512`, and the
   SHA-512 of the file (`sshsig_wrap_sign` in `sshsig.c`).
5. Check the signature with `crypto/ed25519.Verify` ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032),
   [crypto/ed25519](https://pkg.go.dev/crypto/ed25519)), after checking the lengths, because `Verify` panics on a
   public key that is not 32 bytes.

The key type decides two details of steps 2 to 5; the files do not depend on it.

| Key type (issue #46) | Public key | Signature | Signed by Ed25519 |
|---|---|---|---|
| `ssh-ed25519` | `string "ssh-ed25519"`, `string` key of 32 bytes ([RFC 8709](https://www.rfc-editor.org/rfc/rfc8709)) | `string "ssh-ed25519"`, `string` signature of 64 bytes | the signed data of step 4 |
| `sk-ssh-ed25519`, on a FIDO2 security key | the same with the type name of PROTOCOL.u2f, then `string` application | the same type, `string` signature, `byte` flags, `uint32` counter | SHA-256 of the application, flags, counter, SHA-256 of the signed data ([PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f)) |

- With a security key, mirror requires the flag "user present" (0x01), and so do the install scripts. The released
  `ssh-keygen`, up to OpenSSH 10.6p2, has no allowed_signers option for that flag and refuses a line with
  `touch-required`, which only the development tree of
  [`sshsig.c`](https://github.com/openssh/openssh-portable/blob/master/sshsig.c) knows. So the key lines of the
  scripts carry no option, and the scripts read the flag in step 2.
- The timestamp key signs in a job without a person, so it is an `ssh-ed25519` key in a secret of the release
  workflow.
- A key type other than these two, such as ECDSA, would change step 5 to `crypto/ecdsa` and is not planned.
- The key id is the SHA-256 fingerprint of the public key, as `ssh-keygen -l` prints it. `SECURITY.md` lists the
  fingerprints.

## Keys

| Key | Where it lives | Namespace | Use |
|---|---|---|---|
| release, main | offline, on the hardware of the maintainer (issue #46) | `mirror-release` | signs every manifest |
| release, spare | offline, kept apart from the main key | `mirror-release` | signs only when the main key is lost or no longer trusted |
| timestamp | a secret of the scheduled job | `mirror-release-timestamp` | signs the timestamp every day |

- The public keys are inside the binary, each with its namespace, and in the allowed_signers lines of each install
  script. No setting, environment variable, or file adds a key. A key of one namespace never counts for the other.
  `release.CheckWith` takes keys from its caller for tests; a test in `internal/` fails when a file of the program
  outside `internal/release` names it or `release.Keys`.
- A manifest signed by the spare key with `revoke <key id of the main key>` revokes the main key. A binary that
  accepts it records the revocation in the state of [Which manifest counts](#which-manifest-counts) and refuses the
  main key from then on.
- A `revoke` line that names any other key of the binary, or one in a manifest signed by the main key, refuses the
  whole manifest. A stolen main key therefore cannot revoke the spare key, the way back.
- A `revoke` line that names no key of the binary has no effect: it revokes nothing and changes no sequence number.
  It names a key of an older release. The manifest of a rotation carries such a line for the binaries it updates,
  and it stays the newest manifest after the rotation, so refusing the line would refuse that manifest in every
  updated installation. A replayed old rotation manifest then meets the normal sequence check and fails it.
- A manifest with a new revocation of the main key is accepted even when its sequence number is lower than the
  highest one seen, because a stolen main key could have signed a manifest with any number. Accepting it below that
  number installs nothing: the person runs `mirror update` after it.
- Accepting a new revocation, with or without `--version`, also sets the stored highest sequence number to the
  sequence number of that manifest. The higher numbers seen before may come from the revoked key, and keeping them
  would refuse every later manifest of the spare key.

Rotation of a release key, when it is lost or stolen:

1. The maintainer creates a new key pair, the next spare key.
2. The next release is signed with the old spare key, revokes the old main key, and carries the old spare key as its
   main key and the new key as its spare key, in the binary and in the scripts.
3. An installation that updates to that release trusts the new pair. An older binary keeps trusting the old pair
   until it is updated; the revocation protects it from the first manifest on.

A new timestamp key comes with a release, as a second timestamp key next to the old one; the release after it drops
the old one.

When both release keys are lost, no installed mirror can check a new release. The way out:

1. The maintainer publishes the new keys and their fingerprints in `SECURITY.md` and on the release page.
2. The person compares the fingerprint in the new install script with `SECURITY.md`.
3. `mirror uninstall` (it keeps the config file, the keys, and the data), then the new install script with a pinned
   `--version`.

## Verification

Every manifest goes through these checks in this order. Any failure changes nothing, ends the step with the reason,
and is reported.

1. Size limits of the manifest and the signature.
2. The signature, against the release keys inside the binary and the revocations recorded.
3. The strict parse of the manifest.
4. The sequence number, see [Which manifest counts](#which-manifest-counts).
5. The freshness: the timestamp passes the same size, signature, and parse checks with the timestamp key, has not
   expired by the clock of the machine, and names this manifest by sequence number and SHA-256.
6. For each file it downloads: the size while it downloads, then the SHA-256 of the file on disk.

A failed step 5 does not refuse the manifest. It means "the newest release is unknown": the daily check raises
`release-freshness-unknown`, and `mirror update` and the install scripts say that they cannot confirm that the
release is the newest and ask before they go on. `--yes` never answers this question; without a terminal they stop and
name `--version <release>` as the way to install that release.

## Which manifest counts

| Request | Manifest | Sequence number | Freshness | Version |
|---|---|---|---|---|
| The daily check, and `mirror update` without `--version` | `releases/latest/download/release-manifest` | at least the highest one seen | checked | newer than the running version |
| `mirror update --version <tag>` | `releases/download/<tag>/release-manifest` | not checked | not checked | must equal `<tag>` |
| `mirror update --from <folder>` | the manifest in the folder | as without `--version`, or as with it when `--version` is given | the same | the same |

- The highest sequence number seen starts at the number built into the binary. `mirror update` keeps it, and the
  revocations, in the file `release-state` in the folder of the config file, which the service may read and not
  change (the layout of issue #273). The daily check keeps its own in the database.
- `--version` skips only the sequence number and the freshness. The signature, the revocations, and the file hashes
  are checked as always. The command asks a second question that names the version and says that it may be older
  than the newest one; `--yes` answers it. The start of the new version writes the audit log entry `update.install`
  with `"pinned": true`.
- A release whose `schema` is lower than the schema of the database in use cannot read that database: migrations go
  only forward ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)). `mirror update` refuses
  it, unless `--restore <backup>` names a backup whose schema that release reads; then it takes the steps of
  [the way back](#the-way-back) with that backup.
- A release candidate is never the newest release: `latest` points to stable releases only
  ([GitHub Docs: linking to releases](https://docs.github.com/en/repositories/releasing-projects-on-github/linking-to-releases)).
  It is installed with `--version v0.5.0-rc.1`. The daily check never reports one.

## The daily check

- `mirror serve` asks once a day, at a random minute of the day it picks at start, when `update.check = true`
  ([configuration](../use/config-reference.md#updates-of-mirror)).
- It fetches the manifest, the timestamp, and their signatures from `https://github.com/tobias-nawa/mirror/releases`,
  through the SSRF-safe client ([architecture](06-architecture.md)). It follows a redirect only to
  `release-assets.githubusercontent.com`, the host that GitHub documents for downloading release assets
  ([self-hosted runners reference](https://docs.github.com/en/actions/reference/runners/self-hosted-runners)).
- The request sends no cookie, no query, and the `User-Agent` `mirror` without a version.
- It runs the checks 1 to 5 of [Verification](#verification). It downloads no program.
- The node keeps the result in its database: the highest sequence number seen, the revocations, the outcome of the
  last check with its reason, and the last release it accepted. A check that fails keeps that release.
  `mirror update check` shows the result, and `mirror update check --now` checks at once; it exits with 4 while an
  alert of the check is active.
- The log line of a check names its outcome, and for a release that passed the signature check its version; never
  a reason, which can hold text of the release page.

| Result | Alert | Dashboard, terminal UI, `mirror update check`, log |
|---|---|---|
| A newer version, cooldown passed | [`update-available`](12-alerts-and-metrics.md#upkeep-and-capacity) | the version and its date |
| A newer version in its cooldown | none | the version and the date it is offered |
| The fetch failed | `update-check-failed` | the reason, and the last good result |
| The manifest failed checks 1 to 4 | `release-refused` | the check that failed; the last good result stays |
| The timestamp is missing, expired, or names another manifest | `release-freshness-unknown` | "newest release unknown" |

### Cooldown

A new version is offered when the global `policy.cooldown` has passed since its `published` date: 3 days by default
([decision 0005](../decisions/0005-default-cooldown.md)). `mirror update` stops during the cooldown and names the
date. `--skip-cooldown` installs earlier and says so in its output.

## mirror update

```text
mirror update [--version <tag>] [--from <folder>] [--restore <backup>] [--skip-cooldown] [--wait <duration>] [--apply] [--yes]
```

Without `--apply` it is a dry run: it fetches and checks the manifest and prints the steps, and whether the new
version will migrate the database. With `--apply` it asks before it changes anything, and needs `--yes` without a
terminal, as `mirror install` does; only the question about an unknown newest release needs a person.

One run at a time: after step 2 the command creates the file `update.lock` next to the config file, with its
process id and start time, and removes it when it ends. It reads `release-state` only after that. While the file
exists, another run stops and names it. A
lock left by a run that was killed is never taken over: a person checks that no `mirror update` runs and removes
the file.

1. Find the installation: the layout of `mirror install` (issue #273) for the running system, its program, and its
   service definition. An installation in another place stops the command, see
   [Package managers and containers](#package-managers-and-containers).
2. Check the rights: root or an Administrator; for an installation with `--user`, that user.
3. Fetch and check the manifest ([Verification](#verification), [Which manifest counts](#which-manifest-counts)).
4. Download the program for this system into a new file next to the installed program (`mirror.new`,
   `mirror.new.exe`), created by the command with mode 0700, and check its size and SHA-256 on disk; then it gets
   the mode of the program, 0755. On Windows it inherits the access list of the program folder, which only SYSTEM,
   Administrators, and TrustedInstaller may change.
5. Rename the installed program to `mirror.previous` (`mirror.previous.exe`) and move the new file into its place.
   Write the file `updated` in the data folder of the installation, where the new version reads it at its start:
   the old and the new version, the flags, the time, and the account of the caller. Only there: a folder below the
   data folder, such as the one of the database file, may be a link that the service placed. A data folder that is
   a link stops the command in step 2, and the file is created new, never through a link (`O_EXCL`). A database
   path that is not a full path stops the command in step 2, because the way back looks for a backup next to it. Rewrite the service definition when the new release writes another one (not built yet: every
   release so far writes the same one). Restart the service.
6. Wait up to `--wait` (default 5 minutes; a migration of a large database takes time) until the local socket
   answers with the new version and ready: the command runs `mirror status --ready` of the program in place every
   2 seconds, which exits with 0 only when a mirror of its own version answers and serves. No call starts at or after
   the deadline; the last pause ends at it.
7. Write the new sequence number to `release-state`. Print the version and the time it took.

`release-state` holds the line `mirror-release-state 1`, the line `sequence <n>`, and one line `revoke <key id>` per
revocation. The command writes it through a new file and a rename. A file that does not parse stops the command; a
missing file starts from the number inside the binary.

At its start the new version finds the installation that runs it, reads `updated` from its data folder, writes the
audit log entry `update.install` with that account, and removes the file, as `mirror serve` does with `restored`
([restore](11-host-operation.md#restore)). A program that `mirror install` did not place reads no such file.

A failure in steps 1 to 4 changes nothing. A failed swap in step 5 removes `mirror.new` and leaves the service
alone; the old program is still in place. A failure after the swap, in steps 5 and 6, takes
[the way back](#the-way-back).

| System | Swap | Restart |
|---|---|---|
| Linux, system service | link the program to `mirror.previous`, then rename the new file over the program; the running process keeps the old file | `systemctl restart mirror.service` |
| Linux, `--user` | the same below `~/.local/bin` | `systemctl --user restart mirror.service` |
| macOS | the same as Linux | `launchctl kickstart -k system/mirror` |
| Windows | rename the running program to `mirror.previous.exe`, then move the new file into its place: Windows renames a program file in use but does not replace it ([Dynamic-Link Library Updates](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-updates), [MoveFileEx](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexa)) | stop and start through the service manager, with the service code of the installer |

- A test on `windows-2025` in CI renames the running service program and the program that runs the command, and
  starts the new one.
- The service definition of the new release replaces the old one only when the old one is the definition that the
  running program writes, byte for byte; any other definition stops the command before step 5.
- The service steps are the ones of the installer (`internal/installer`): the same programs at fixed paths, fixed
  argument lists, no shell. The update adds no other way to restart a service.

### The way back

When the new version does not answer within `--wait`, or a step of 5 after the swap fails:

1. Stop the service. Only then look for a backup: the new version may write one until it stops.
2. Move `mirror.previous` back into place, and the service definition of the old version with it.
3. If the database has a schema newer than the old program reads (a backup of the database with a time after the
   start of the update is there), run the old program with
   `mirror backup restore <name>` for the backup that the new version wrote before its first migration, named
   `<database file>.schema-<n>.<time>.backup` with a time after the start of the update
   ([restore](11-host-operation.md#restore)). Changes made after that backup are lost. Until that command exists
   (issue #103), the command leaves the service stopped and names the backup.
4. Start the service and wait as in step 6.
5. Exit 1 with the reason, and point to the log of the failed start.

- `mirror.previous` stays until the next update replaces it, so a person can go back by hand with the same steps.
- In a cluster the restore of a backup is not a way back. On a member of a cluster the command stops after step 2,
  leaves the node stopped, and names the way back of the cluster
  ([upgrades](10-cluster-mode.md#upgrades-with-nodes-on-different-releases)).

## Without internet access

`mirror update --from <folder>` reads `release-manifest`, `release-timestamp`, their signatures, and the program
for this system from the folder, and runs every check of [Verification](#verification). The folder is a copy of the
release folder, for example on a file share. Each file must be a regular file: a link, a named pipe, or a device
stops the command before it opens the file. A timestamp older than 7 days makes the newest release unknown, as
online.

## Package managers and containers

An installation that `mirror install` did not make does not update itself. `mirror update` stops with exit code 1:

```text
mirror update: /usr/bin/mirror was not installed by mirror install. Update it the way it was installed, for example with the package manager or a new container image.
```

- A package of an operating system sets the variable `packager` at build time, next to `version` and `commit`
  (`-ldflags "-X main.packager=<name>"`). A binary with that value never
  updates itself, and the message names the package manager.
- A container image has no service manager in the layout of the installer, so step 1 stops there.

## Messages and exit codes

The codes are those of [host operation](11-host-operation.md#exit-codes).

| Exit code | When |
|---|---|
| 0 | updated, or already the newest version |
| 1 | a check failed, the installation is not one of `mirror install`, or the way back ran |
| 2 | wrong usage |
| 4 | a newer version exists and its cooldown has not passed; nothing was changed |

Each message names the check and the value that failed, as in `the manifest has sequence 15, but this installation
saw 17; nothing was changed`.

## Tests

- The parsers and the signature check: valid files of both key types, made with `ssh-keygen -Y sign` in a test where
  it exists, and refusals of a wrong signature, the wrong namespace, a key of the other namespace, a key that is not
  inside the binary, a revoked key, a lower sequence number, an expired timestamp, a timestamp for another manifest,
  a wrong size, and a wrong SHA-256; fuzzing of the parsers.
- An update from one version to the next, and back after a failed start, on Linux, macOS, and Windows, with
  programs built for the test and a release folder served from the test.
- The install scripts and `mirror update` against the same release folder.

## Open decisions

None on this page. The key type of the release keys is the choice of issue #46.
