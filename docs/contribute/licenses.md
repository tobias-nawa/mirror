# Licenses

mirror is under the [MIT license](../../LICENSE). Every dependency is listed here with its pin and its license. The
gate `deps` fails when a Go module, a pinned tool, or a workflow action is used but not listed.

Adding a dependency needs an accepted issue, a pin, a row here, and a
[decision record](../decisions/README.md) ([CONTRIBUTING.md](../../CONTRIBUTING.md#rights-and-dependencies)).

## In the binary

| Dependency | Pinned in | License | Used for |
|---|---|---|---|
| Go standard library | `go.mod` (`go` line) | BSD-3-Clause | everything |

There is no third-party module in the binary.

## Development tools

These run on a developer machine and in CI. They are not part of the binary.

| Dependency | Pinned in | License | Used for |
|---|---|---|---|
| Go toolchain | `go.mod` (`go` line) | BSD-3-Clause | compiler, `gofmt`, `go vet` |
| `github.com/zricethezav/gitleaks/v8` | `tools/pins.txt` | MIT | finds committed secrets |
| `github.com/rhysd/actionlint/cmd/actionlint` | `tools/pins.txt` | MIT | checks workflow files |
| `golang.org/x/vuln/cmd/govulncheck` | `tools/pins.txt` | BSD-3-Clause | finds known vulnerabilities in Go code |

The go command builds each tool from its module at the pinned version and checks the module and its own dependencies
against the Go checksum database. `just`, `git`, and `bash` come from the developer's system and are not pinned.

## Workflow actions

None yet.
