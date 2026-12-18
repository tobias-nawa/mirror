# mirror

A security-first mirror for software dependencies. Self-hosted, written in Go, MIT licensed.

**Status: planning.** There is no code and no release yet. Do not use it.

## What it will do

mirror sits between your machines and the public package registries. Every package comes through it.

- Hold back new versions for a cooldown period (3 days by default), because a fresh release is the one most likely to
  be compromised.
- Verify hashes, and block a known version whose content changes.
- Block packages that are reported as malware, including copies already in the cache.
- Keep a local cache with limits for size and age.
- Record who pulled what in an audit log.
- Offer a web UI for configuration that can be turned off. A config file with safe defaults always works.

## Planned package types

First: Go modules, PyPI, npm. After that: OCI images, Cargo, RPM, APT, Maven, NuGet.

## Contributing

The contribution rules and the issue backlog are being set up. Please wait for `CONTRIBUTING.md` before opening a pull
request.

## License

[MIT](LICENSE)
