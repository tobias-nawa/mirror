# 0080: The install scripts check a signed SHA256SUMS with ssh-keygen

## Context

mirror installs with one command per system: `install.sh` for Linux and macOS, `install.ps1` for Windows, attached to
each release. A script that only compares the hash of the binary with `SHA256SUMS` from the same download protects
against a broken download, not against a changed release: whoever can change the binary can change `SHA256SUMS`. The
scripts must check a signature of `SHA256SUMS` against a key they carry, with a tool that the system already has.

Tools that check a signature:

| Tool | Linux | macOS | Windows |
|---|---|---|---|
| `ssh-keygen -Y verify` (OpenSSH 8.1 or later, [`ssh-keygen(1)`](https://man.openbsd.org/ssh-keygen.1)) | part of the OpenSSH client, installed on most desktop and server systems | part of the system | the OpenSSH client, a feature on demand since Windows 10 build 1809 and Windows Server 2019 |
| `minisign` | a package to install | a package to install | a program to install |
| `gh attestation verify` | GitHub CLI and a GitHub login | the same | the same |
| `openssl` with ECDSA | most systems | LibreSSL | none |

The [Microsoft overview of OpenSSH for Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-overview)
lists OpenSSH as not installed by default on Windows 10 build 1809 and later and on Windows Server 2019 and 2022, and
as installed on Windows Server 2025. The Microsoft documentation names no OpenSSH version per Windows release, so the
script tests whether `ssh-keygen` knows `-Y` instead of reading a version.

The release key is part of signed releases (#46), which plan an offline signature on a hardware key.

Alternatives considered:

- minisign. The planned format of the release manifest, but no system ships it, so the person would install a tool
  first.
- `gh attestation verify`. Needs the GitHub CLI and a login, and trusts GitHub and Sigstore instead of the key of the
  project. It stays an extra check for those who have it.
- ECDSA with `openssl` and .NET. No tool covers all three systems, and Windows PowerShell 5.1 has no Ed25519.
- The hash alone. Does not detect a changed release.
- Code signing (Authenticode, Apple Developer ID). Checks the binary only, needs certificates from third parties, and
  is a separate decision.

## Decision

Decision: the install scripts check `SHA256SUMS.sig`, an SSH signature (SSHSIG) of `SHA256SUMS` in the namespace
`mirror-release`, with `ssh-keygen -Y verify` against one allowed_signers line fixed in each script, because OpenSSH
ships on the three systems or comes from the system itself, and the key is the release key of #46.

- A release has `SHA256SUMS`, `SHA256SUMS.sig`, one binary per system named `mirror_<version>_<os>_<arch>`
  (`.exe` on Windows; `<os>` is `linux`, `darwin`, or `windows`, `<arch>` is `amd64` or `arm64`), `install.sh`, and
  `install.ps1`.
- Each script carries the release key as one allowed_signers line with the principal `mirror-release` and
  `namespaces="mirror-release"`. #46 decides the key type: `ssh-ed25519`, or `sk-ssh-ed25519` on a FIDO2 security
  key, which `ssh-keygen -Y sign` supports. The scripts take the line as it is, whatever the type. The namespace keeps
  an SSH login signature of the same key from passing as a release signature.
- Until #46 sets the key, the line holds a placeholder, and the scripts refuse to run.
- No environment variable, argument, or file changes the key or the release URL. The tests run a copy of a script
  with these lines replaced.
- The order: check the arguments, the system, the architecture, and the tools; download `SHA256SUMS` and its
  signature into a new private temporary folder over HTTPS, redirects included; check the signature; find exactly one
  line for `mirror_<version>_<os>_<arch>`; with `--version`, require that version; download the binary from the folder
  of the version that the signed file names; compare its SHA-256. Any mismatch stops the script before it runs
  anything, with the reason.
- Then the script runs `mirror install` as a dry run, asks, and runs `mirror install --apply`; on Linux and macOS
  through `sudo` unless it runs as root or with `--user`. `--yes` skips the question and passes `--yes` on. Without a
  terminal and without `--yes`, it stops after the dry run. The script writes only into its temporary folder and
  removes it on exit; `mirror install` places the binary.
- Without `ssh-keygen`, or with one older than OpenSSH 8.1, the script stops and says how to install or update the
  OpenSSH client. On Windows the script tries the `ssh-keygen` of Windows (`System32\OpenSSH`), then the one of the
  Microsoft MSI (`Program Files\OpenSSH`), then each one on the `PATH`, and keeps the first that knows `-Y`.
- The shell script runs only through its last line, `main "$@"`: a download that stops halfway defines functions and
  runs nothing. `mirror install` reads from the terminal or from `/dev/null`, never from the rest of a piped script.
  curl starts with `-q`, so no `.curlrc` changes the download. Under Rosetta 2 the script installs the arm64 binary.
- The PowerShell script runs as one script block, so `irm | iex` leaves no variables or functions in the session. Its
  temporary folder has a protected access list with only the current user, and it stops when a download did not end
  on HTTPS: unlike PowerShell 7.4, Windows PowerShell 5.1 documents no refusal of a redirect from HTTPS to HTTP.

## Consequences

- A changed binary or `SHA256SUMS` needs the release key to pass.
- Rollback: with a pinned `--version`, an older signed `SHA256SUMS` fails. With `latest`, whoever controls the
  download can serve an older release with its valid signature, and the script cannot tell. The signed manifest with a
  sequence number of #46 is the place to close this; until then, a pinned version avoids it. `SECURITY.md` says so.
- The script itself comes from the release over HTTPS. Its key is only as trustworthy as that download; who wants
  more reads the script before running it.
- On Windows 10, Windows 11, and Windows Server 2019 and 2022 without the OpenSSH client, the person adds it first
  (`Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0`, as in
  [Get started with OpenSSH for Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)).
  Where that client is older than OpenSSH 8.1, the person installs the current release of the Microsoft fork,
  [PowerShell/Win32-OpenSSH](https://github.com/PowerShell/Win32-OpenSSH/releases), as an MSI or with
  `winget install Microsoft.OpenSSH.Preview`. Minimal Linux containers have no `ssh-keygen` either; there the person
  installs the OpenSSH client first.
- A temporary folder mounted `noexec` stops the script after the hash check; the script names `TMPDIR` as the way out.
- A new release key means new scripts. Old scripts refuse releases signed with the new key.
- The CI runs the scripts against a fake release on Linux, macOS, and Windows, and skips where `ssh-keygen` cannot
  check signatures.

## Status

Superseded in part by [0083](0083-one-signed-manifest-and-an-online-timestamp.md): the scripts check the release
manifest, signed by the main or the spare release key, and the release timestamp in place of a signed `SHA256SUMS`
(the format: [updates](../concepts/15-updates.md#the-release-files)). The rest of this record stands.
