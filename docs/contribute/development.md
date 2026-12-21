# Development

How to build and test mirror on your machine. Linux, macOS, and Windows are supported the same way.

## Requirements

| Tool | Why |
|---|---|
| Go, any version from 1.21 on | builds the code; it fetches the exact Go version this project pins by itself |
| [just](https://just.systems/) | runs the recipes below |
| git | the recipes read the commit and the file list from it |
| bash | the recipes are bash; on Windows use Git Bash |

No C compiler is needed: mirror builds with `CGO_ENABLED=0`.

## The pinned Go version

The `go` line of `go.mod` names the Go version. The `justfile` sets `GOTOOLCHAIN` to exactly that version, so the `go`
command downloads that toolchain once and checks it against the Go checksum database. The Go that your system has
installed only starts the download. To update Go, change the `go` line; pick a release that is at least two weeks old.

If you call `go` directly instead of `just`, set the variable yourself, for example `GOTOOLCHAIN=go1.27.5 go test ./...`.
Some Linux distributions set `GOTOOLCHAIN=local`, and then a plain `go` refuses to build with an older version.

## Commands

| Command | What it does |
|---|---|
| `just` | lists all recipes |
| `just build` | builds `work/bin/mirror` |
| `just build-all` | builds for Linux, macOS, and Windows on amd64 and arm64 into `work/dist/` |
| `just run version` | builds, then runs the binary with the arguments you give |
| `just fmt` | formats the Go sources |
| `just lint` | formatting, `go vet`, the gates, your commit messages, and secrets in staged changes |
| `just lint-all` | `lint`, plus `go vet` for every platform, secrets in the whole history, `govulncheck`, `actionlint`, `zizmor`, ShellCheck (needs `python3`) |
| `just hooks` | once per clone: runs `just lint` before every commit and checks every commit message |
| `just workflows` | audits the workflow files with `zizmor` (needs `python3`) |
| `just shellcheck` | checks the shell scripts and git hooks with ShellCheck (needs `python3`) |
| `just agents` | writes the skill copies after you changed a file in `tools/agent_files/` |
| `just test` | runs the tests |
| `just test-race` | runs the tests with the race detector (needs a C compiler) |
| `just ready` | `lint`, the tests, and coverage of your changes; run it before every pull request |
| `just fuzz 60` | runs every fuzz target for 60 seconds each |
| `just coverage origin/main` | runs the tests and checks the coverage floor and 80% of your changed lines ([testing](testing.md)) |

Everything a recipe writes goes to `work/`, which git ignores. Put your own scratch files in `work/tmp/`.

## Gates

A gate is a small Go program in `tools/gates/` that checks one rule of `AGENTS.md`. `just lint` runs them all, and so
does `just test`, through a test that runs every gate on the repository. There are no exception lists. When a gate is
wrong, fix the gate in its own pull request.

| Gate | Rule | Why |
|---|---|---|
| `size` | source file at most 500 lines | a reader, human or agent, takes in a file of that size in one pass; past it, wiring mistakes slip through |
| `size` | function at most 80 lines, cyclomatic complexity 15, 6 parameters, nesting depth 5 | a short, flat function is checked in one go; many related values belong in one struct |
| `dirsize` | at most 60 files directly in a directory under `cmd/`, `internal/`, `tools/`, `scripts/`, `api/` | a directory that is listed and read at once; split by role, never by number |
| `comments` | `TODO(#n)` is the only task marker; no banner comments; no commented-out code | a marker without an issue is never done; git keeps old code |
| `spdx` | copyright and license header in every source file | every file says under which license it is |
| `ascii` | printable ASCII, tabs, and LF only | no em dashes or curly quotes, no invisible characters that hide text from a reviewer, no CRLF |
| `english` | no German text | repository content is US English |
| `conflicts` | no merge conflict markers | a marker that was committed breaks the file |
| `private` | no home paths, private IP addresses, email addresses, session ids, or words from your [private word list](#private-words) | the repository is public |
| `tree` | no symlinks, no paths that differ only in case; under `docs/` only the folders `concepts`, `screens`, `decisions`, `contribute`, `maintain`, `use` | Windows and macOS check symlinks and case out wrongly; the repository holds code and documentation, so research notes and plans get no folder |
| `binary` | no executable, object file, or archive (ELF, PE, Mach-O, WebAssembly, Java class, ar, zip, gzip, xz, zstd, 7z, bzip2, lz4, tar), whatever its name; no file over 4 MiB | a binary cannot be reviewed, and git keeps every committed file in every clone; test data that a test needs as an archive is kept as text and built by the test |
| `prose` | Markdown without marketing words, filler phrases, UK spellings, or a space before `%` | the part of the [writing style](style.md) a program can find; it holds for every author and every coding agent |
| `links` | relative Markdown links and anchors resolve | a dead link is found before the reader finds it |
| `agents` | skill copies equal their source; pointer files hold only `@AGENTS.md`; byte budgets; no HTML comments or hidden elements in files agents read | every agent reads the same rules, and no rule is hidden from the reviewer |
| `workflows` | no `statuses: write`, no self-hosted runners, no `github.event.*` in `run:`, no language model that reads outsider text, no `pull_request_target` with the head of the pull request | the patterns `zizmor` does not reject |
| `codeowners` | agent, CI, and tool files are owned by the maintainer alone | a later folder owner cannot take over the files that steer agents and checks |
| `deps` | Go modules, tools, pip packages, actions, and images are pinned and listed with their license | [licenses](licenses.md) |

A function over a limit is split, returns early, or takes a struct. "Explain why, not what" and "cite the source of a
number" cannot be checked by a program; they are review items ([style](style.md)).

| Command | What it does |
|---|---|
| `go run ./tools/gates list` | names every gate with one line of explanation |
| `go run ./tools/gates <gate>` | runs one gate |
| `go run ./tools/gates pr-title "<title>"` | checks a pull request title |
| `go run ./tools/gates pr-text <file>` | checks a pull request text; the title comes from `$PR_TITLE` |
| `go run ./tools/gates issue-form <file>` | compares an issue text with the issue forms |
| `go run ./tools/gates coverage <profile> [base]` | checks a cover profile against the floor and, with a base ref, the changed lines |
| `go run ./tools/gates tool <name> [args]` | runs a tool pinned in `tools/pins.txt` |

The third-party tools are built from pinned Go modules or installed from a wheel pinned by hash
([licenses](licenses.md)); nothing is installed by hand.

## Private words

The gate `private` also looks for names that only you know. Put them in `.private-words` in the root of your main
checkout, one per line: host names of your own network, your own user names, and code names of your projects. Git
ignores the file, and every linked worktree of the clone reads the same file.

- A word has at least 3 characters; a shorter one fails the gate.
- Blank lines and lines that start with `#` are skipped.
- A word also matches inside a longer word, and case does not matter.
- The gate checks every file it reads and your commit messages (`just lint` and the commit hook).
- `pr-title` and `pr-text` check a pull request title and text against the same list.
- A finding names the file and line, the commit, or the line of the pull request text, and the line of the list. The gate never prints a word.

Without the file the gate checks only its patterns, as in CI.

## Continuous integration

Every pull request runs these workflows from `.github/workflows/`:

| Workflow | What it does |
|---|---|
| `check.yml` | gates; build and tests on Linux, macOS, and Windows, with the race detector on Linux; coverage; `zizmor` and ShellCheck; dependency review. Summary job: `check-ok` |
| `pr-meta.yml` | title and text of the pull request, with the gate of the base branch. Summary job: `pr-meta-ok` |
| `codeql.yml` | code scanning for Go and for the workflow files |

`scorecard.yml` (OpenSSF Scorecard) and `labels.yml` (labels from `.github/labels.tsv`) run on `main`.
`issue-check.yml` runs on every new or edited issue from outside: it sets `needs-info` and says which required
sections of the form are empty. Every workflow
starts without permissions, pins its actions by commit SHA, and passes pull request data only through `env:`.
`just lint-all` and `just workflows` run the same checks on your machine.

## Layout

| Path | Content |
|---|---|
| `cmd/mirror/` | the command line and `main` |
| `internal/` | the packages of the server (not there yet) |
| `tools/gates/` | the gates: checks that enforce the rules of `AGENTS.md` |
| `tools/pins.txt` | the pinned third-party tools the gates run |
| `docs/` | concepts, screens, decisions, and guides |
