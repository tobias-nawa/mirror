# 0085: Leaf packages above the core make room in cmd/mirror and internal/service

## Context

A source directory holds at most 60 files (the `dirsize` gate). `cmd/mirror` and `internal/service` have reached it,
so a new feature has to merge files to fit. The layer rules of
[06-architecture](../concepts/06-architecture.md#layer-rules) say which package may import which, and were not
checked by a test yet.

| Option | Effect |
|---|---|
| Raise the limit | The gate exists to keep a directory readable and its role narrow; a higher limit only moves the problem. |
| Move the request path of the core into packages of its own | The path that checks hashes before a file is served would need its state across packages. Most open branches change it. |
| Move leaves: code that depends on the core while the core does not depend on it | The core stays one package. Each new package reaches the core through the exported frame of `*service.API`, as `service/mirrors` and `service/exemptions` do. |

## Decision

Decision: the web login (`service/login`), the reads of users and tokens (`service/accounts`), and the reads and
exports of the audit log (`service/auditlog`) become packages above `service`, because they depend on the core and
the core does not depend on them. The request path stays in `service`. `service/user` and `service/admin` keep
their method sets, so the API and web packages do not change.

Decision: the commands that run on the host and call the running server move to `cmd/mirror/internal/cli`, with the
argument rules that the command line and the handler of the local socket share in `cmd/mirror/internal/cliflag`.
`cli` never imports `service`, `store`, or `blob`, because a command next to the running server must reach it
through the local socket only. Otherwise there would be two writers on one database, and changes that skip the
core.

Decision: `internal/layers_test.go` reads the table of 06-architecture and checks the imports of every package that
builds the binary, because a rule without a check drifts. A row marked "(planned)" names a package that does not
exist yet. Test files are checked once the split has moved the tests that build their fixtures from packages
outside their row.

## Consequences

- The moves are separate pull requests: first the exported frame methods and helpers, then a `git mv` with few
  changed lines per file, so that open branches can merge `main` and keep their edits.
- The package `auth/oidc` gets its row: it imports no package of mirror.
- A new package needs a row in the table before its first file, or the test fails.

## Status

Accepted.
