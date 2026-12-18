# Decision records

A decision record states one decision, why it was made, and what follows from it. Records are durable: they are written
neutrally ("Decision: X, because Y") and are not edited to rewrite history. Contributors do not reopen a recorded
decision in a pull request; open an issue with new facts instead.

## When a record is needed

- An architecture choice.
- A new dependency (module, action, tool, vendored file, container image).
- A changed security default.

## Format

Copy [0000-template.md](0000-template.md) to the next free number and a short file name, for example
`0014-short-title.md`. Sections:

- Context: the problem and the alternatives considered.
- Decision: one sentence in the form "Decision: X, because Y", then details.
- Consequences: what gets easier, what gets harder, follow-up work.
- Status: `accepted`, or `superseded by NNNN`.

To change a decision, write a new record and mark the old one `superseded by NNNN`. Add every record to the index.

## Index

| Number | Title | Status |
|---|---|---|
| [0001](0001-go-static-binary-few-dependencies.md) | Go, one static binary, few dependencies | accepted |
| [0002](0002-server-rendered-web-ui.md) | Server-rendered web UI with Go templates and htmx | accepted |
| [0003](0003-sqlite-encrypted-store.md) | SQLite in pure Go with an encrypted database file | accepted |
| [0004](0004-two-ports.md) | Two separate ports for packages and administration | superseded by 0015 |
| [0005](0005-default-cooldown.md) | Default cooldown of 3 days | accepted |
| [0006](0006-gates-in-go.md) | Gates are written in Go | accepted |
| [0007](0007-config-file-equal-to-web-ui.md) | The config file is an equal to the web UI | accepted |
| [0008](0008-teams-from-the-first-version.md) | Teams from the first version | accepted |
| [0009](0009-installer-subcommand.md) | The installer is a subcommand of the binary | accepted |
| [0010](0010-admin-api-versioning.md) | Admin API versioned in the path, with an OpenAPI schema | accepted |
| [0011](0011-local-cache-and-safety-rules.md) | Local cache with limits and fixed safety rules | accepted |
| [0012](0012-release-order-and-signing.md) | Releases after local operation, signed offline | accepted |
| [0013](0013-pinned-development-tools.md) | Development tools run from pinned Go modules | accepted |
| [0014](0014-mit-license.md) | MIT license, not a copyleft license | accepted |
| [0015](0015-three-ports.md) | Three ports for packages, users, and administration | accepted |
| [0016](0016-tls-off-loopback.md) | A port off loopback needs TLS | superseded by 0018 |
| [0017](0017-operators-set-their-policy.md) | Strict defaults, and the operator sets the policy | accepted |
| [0018](0018-tls-default-off-loopback.md) | TLS off loopback is the default, and the operator can turn it off | superseded by 0019 |
| [0019](0019-tls-on-by-default.md) | TLS is on by default, with a certificate authority of mirror's own | accepted |
| [0020](0020-config-file-format.md) | The config file is a strict subset of TOML, read by our own parser | accepted |
| [0021](0021-archives-read-in-memory.md) | Archives are read in memory with limits, never extracted or executed | accepted |

## Open decisions

These have no record yet. Each gets an issue with the label `decision-needed` and a record when decided.

- Port numbers for the repository port, the user port, and the admin port.
- OIDC library.
- Encryption of cached package files (candidate: only files from upstreams with credentials).
- Hugging Face models as a package type.
