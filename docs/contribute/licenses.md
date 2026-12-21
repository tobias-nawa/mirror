# Licenses

mirror is under the [MIT license](../../LICENSE). Every dependency is listed here with its pin and its license. The
gate `deps` fails when a Go module, a pinned tool, a pip package, or a workflow action is used but not listed.

Adding a dependency needs an accepted issue, a pin, a row here, and a
[decision record](../decisions/README.md) ([CONTRIBUTING.md](../../CONTRIBUTING.md#rights-and-dependencies)).

## In the binary

| Dependency | Pinned in | License | Used for |
|---|---|---|---|
| Go standard library | `go.mod` (`go` line) | BSD-3-Clause | everything |
| `modernc.org/sqlite` | `go.mod`, `go.sum` | BSD-3-Clause; SQLite itself is public domain | the database and its encrypted file ([decision 0041](../decisions/0041-sqlite-driver.md)) |
| `modernc.org/libc` | `go.mod`, `go.sum` | BSD-3-Clause; carries code under MIT and BSD-3-Clause | C library in Go, required by `modernc.org/sqlite` |
| `modernc.org/mathutil` | `go.mod`, `go.sum` | BSD-3-Clause | required by `modernc.org/libc` |
| `modernc.org/memory` | `go.mod`, `go.sum` | BSD-3-Clause | memory allocator, required by `modernc.org/libc` |
| `golang.org/x/sys` | `go.mod`, `go.sum` | BSD-3-Clause | access control lists on Windows ([decision 0025](../decisions/0025-windows-acl-with-x-sys.md)); system calls, required by `modernc.org/sqlite` and `modernc.org/libc`; processor features, required by `golang.org/x/crypto` |
| `golang.org/x/mod` | `go.mod`, `go.sum` | BSD-3-Clause | the Go checksum database: signed notes and tree proofs ([decision 0042](../decisions/0042-go-checksum-database.md)); only the packages `sumdb`, `sumdb/note`, `sumdb/tlog`, `module`, `semver`, and `internal/lazyregexp` are in the binary |
| `golang.org/x/crypto` | `go.mod`, `go.sum` | BSD-3-Clause | password hashes with Argon2id ([decision 0024](../decisions/0024-argon2id-password-hash.md)); only the packages `argon2` and `blake2b` are in the binary |
| `github.com/dustin/go-humanize` | `go.mod`, `go.sum` | MIT | required by `modernc.org/libc` |
| `github.com/remyoudompheng/bigfft` | `go.mod`, `go.sum` | BSD-3-Clause | required by `modernc.org/mathutil` |
| `github.com/google/uuid` | `go.mod`, `go.sum` | BSD-3-Clause | required by `modernc.org/libc`, Linux and macOS only |
| `github.com/mattn/go-isatty` | `go.mod`, `go.sum` | MIT | required by `modernc.org/libc`, macOS and Windows only |
| `github.com/ncruces/go-strftime` | `go.mod`, `go.sum` | MIT | required by `modernc.org/libc`, macOS and Windows only |
| SecLists `Passwords/Common-Credentials/Pwdb_top-10000000.txt` | SHA-256 of `internal/auth/common-passwords.txt` in `internal/auth/blocklist.go` and [decision 0070](../decisions/0070-common-password-list-from-seclists.md) | MIT | the list of common and leaked passwords, cut to 15 to 128 characters |
| htmx 2.0.11, `dist/htmx.min.js` of the npm package `htmx.org` (<https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.11.tgz>) | SHA-256 of `internal/web/static/htmx.min.js` in `internal/web/static.go` and [decision 0074](../decisions/0074-htmx-2-0-11-vendored.md) | 0BSD | partial page updates in the web UIs ([decision 0002](../decisions/0002-server-rendered-web-ui.md)) |

The third-party modules in the binary are the database driver, `golang.org/x/sys`, `golang.org/x/crypto`,
`golang.org/x/mod`, and the modules the driver requires. `go.sum` pins each by hash, and the go command checks each against the Go checksum database.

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

## Test data

Copied into the repository and read by the tests only. They are not part of the binary, and no test downloads them.

| Files | Source and commit | License | Used for |
|---|---|---|---|
| `internal/config/testdata/toml-test/` | [`toml-lang/toml-test`](https://github.com/toml-lang/toml-test), commit `96fd088448ec0f4d9f061c730ed7854399c46faf`: the list `tests/files-toml-1.0.0`, every `.toml` file it names, and the `.json` file of each valid case inside the subset of [decision 0020](../decisions/0020-config-file-format.md) | MIT, copyright 2018 TOML authors | the config parser refuses every invalid case, reads every valid case inside the subset to the expected values, and refuses every other valid case with the form it does not support |

To move to a newer commit, copy the same files from it, remove the `.json` file of each valid case that the parser
refuses, check each refusal by hand, and update the commit here, the case counts in
`internal/config/tomltest_test.go`, and the list in `internal/config/tomltest_cases_test.go`.
