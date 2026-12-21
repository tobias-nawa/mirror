# mirror

[![check](https://github.com/tobias-nawa/mirror/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/tobias-nawa/mirror/actions/workflows/check.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/tobias-nawa/mirror/badge)](https://scorecard.dev/viewer/?uri=github.com/tobias-nawa/mirror)

A security-first mirror for software dependencies. Self-hosted, written in Go, MIT licensed.

**Status: planning.** `mirror serve` starts the repository port, reads the malware feed of the OSV export, and blocks
every version until the first read is complete. `mirror token create --kind pull --name <name>` prints the pull token
a client needs. `mirror config reload` applies a changed config file without a restart. `mirror install` shows the steps that set
mirror up as a service, and makes them with `--apply`. `mirror update` installs a newer signed release the same way
and goes back when it does not start; `mirror update check` shows what the daily check of the running mirror found.
There is no release yet. Do not use it.

## What it will do

mirror sits between your machines and the public package registries. Every package comes through it.

- Hold back new versions for a cooldown period (3 days by default), because a fresh release is the one most likely to
  be compromised.
- Verify hashes, and block a known version whose content changes.
- Block packages that are reported as malware, including copies already in the cache.
- Keep a local cache with limits for size and age.
- Record who pulled what in an audit log.
- Offer a web UI for configuration that can be turned off. A config file with safe defaults always works.

## Install

There is no release yet. From the first release on, one command installs mirror. It checks the signed release
manifest and the size and hash of the binary, checks that the release is the newest one, shows what `mirror install`
will set up, and asks before it changes anything ([updates](docs/concepts/15-updates.md),
[decision 0083](docs/decisions/0083-one-signed-manifest-and-an-online-timestamp.md)).

Linux and macOS:

```sh
curl -fsSL https://github.com/tobias-nawa/mirror/releases/latest/download/install.sh | sh
```

Windows, in PowerShell:

```powershell
irm https://github.com/tobias-nawa/mirror/releases/latest/download/install.ps1 | iex
```

The scripts need the OpenSSH client (`ssh-keygen`, OpenSSH 8.1 or later) to check the signature, and `install.sh`
needs curl 7.63.0 or later; if one is missing or too old, the script says so. When the script cannot confirm that the release is the newest one, it
says so and asks; without a terminal it stops. To install a given version, which skips that check, download the script
and run `sh install.sh --version v0.3.0` or `powershell -File install.ps1 --version v0.3.0`; on Linux, `--user` sets
mirror up as a service of your own account. How to check a release by hand: [SECURITY.md](SECURITY.md#verifying-a-release).

## Planned package types

First: Go modules, PyPI, npm. After that: OCI images, Cargo, RPM, APT, Maven, NuGet.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Coding agents read [AGENTS.md](AGENTS.md). All guides:
[docs/](docs/README.md).

## Security

Report vulnerabilities privately: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
