# Licenses

mirror is under the [MIT license](../../LICENSE). Every dependency is listed here with its pin and its license. The
gate `deps` fails when a Go module, a pinned tool, a pip package, or a workflow action is used but not listed.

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
| `zizmor` | `tools/requirements.txt` | MIT | audits the workflow files |
| `shellcheck-py` | `tools/requirements.txt` | MIT | checks shell scripts; the wrapper is MIT, ShellCheck itself is GPL-3.0 and runs as a separate program |

The go command builds each tool from its module at the pinned version and checks the module and its own dependencies
against the Go checksum database. `zizmor` and ShellCheck are not Go tools; pip installs their wheels and refuses a file whose
hash is not in `tools/requirements.txt`. `just`, `git`, `bash`, and `python3` come from the developer's system and are not
pinned.

## Workflow actions

Pinned by full commit SHA in `.github/workflows/`. They run on GitHub's runners and are not part of the binary.

| Dependency | License | Used for |
|---|---|---|
| `actions/checkout` | MIT | checks out the code |
| `actions/dependency-review-action` | MIT | fails a pull request that adds a vulnerable or copyleft dependency |
| `github/codeql-action` | MIT | code scanning for Go and the workflow files; uploads Scorecard results |
| `ossf/scorecard-action` | Apache-2.0 | OpenSSF Scorecard |
