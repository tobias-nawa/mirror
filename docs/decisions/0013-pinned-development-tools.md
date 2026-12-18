# 0013: Development tools run from pinned Go modules

## Context

The gates need three third-party tools: a secret scanner, a workflow linter, and a vulnerability checker. A tool that
each developer installs by hand has a different version on every machine, and an installer script or a package
manager would be one more thing to trust. The project also keeps a single language
([0006](0006-gates-in-go.md)).

## Decision

Decision: run development tools with `go run module@version` from the pins in `tools/pins.txt`, because the go command
builds an exact version and checks it against the checksum database, with no install step.

- Pinned tools: `gitleaks`, `actionlint`, `govulncheck`.
- A tool is updated by changing its line, to a release that is at least two weeks old.
- Each tool is listed with its license in [licenses.md](../contribute/licenses.md).

## Consequences

- Only tools written in Go can be pinned this way. A tool in another language needs its own pin by hash: `zizmor`
  and ShellCheck come from wheels pinned in `tools/requirements.txt`.
- The first run of a tool compiles it; later runs come from the build cache.
- The tools are not linked into the `mirror` binary, so they do not count against
  [0001](0001-go-static-binary-few-dependencies.md) for the product, but they are still dependencies of the project.

## Status

Accepted.
