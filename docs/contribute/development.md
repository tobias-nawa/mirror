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
| `just lint-all` | `lint`, plus `go vet` for every platform, secrets in the whole history, `govulncheck`, `actionlint` |
| `just hooks` | once per clone: runs `just lint` before every commit and checks every commit message |
| `just workflows` | audits the workflow files with `zizmor` (needs `python3`) |
| `just agents` | writes the skill copies after you changed a file in `tools/agent_files/` |
| `just test` | runs the tests |
| `just ready` | `lint` and `test`; run it before every pull request |
| `just fuzz 60` | runs every fuzz target for 60 seconds each |
| `just coverage` | prints the statement coverage |

Everything a recipe writes goes to `work/`, which git ignores. Put your own scratch files in `work/tmp/`.

## Gates

A gate is a small Go program in `tools/gates/` that checks one rule of `AGENTS.md`. `just lint` runs them all, and so
does `just test`, through a test that runs every gate on the repository.

| Command | What it does |
|---|---|
| `go run ./tools/gates list` | names every gate with one line of explanation |
| `go run ./tools/gates <gate>` | runs one gate |
| `go run ./tools/gates pr-title "<title>"` | checks a pull request title |
| `go run ./tools/gates pr-text <file>` | checks a pull request text; the title comes from `$PR_TITLE` |
| `go run ./tools/gates issue-form <file>` | compares an issue text with the issue forms |
| `go run ./tools/gates tool <name> [args]` | runs a tool pinned in `tools/pins.txt` |

There are no exception lists. When a gate is wrong, fix the gate in its own pull request. The third-party tools are
built from pinned Go modules ([licenses](licenses.md)); nothing is installed.

## Continuous integration

Every pull request runs these workflows from `.github/workflows/`:

| Workflow | What it does |
|---|---|
| `check.yml` | gates, build, and tests on Linux, macOS, and Windows; `zizmor`; dependency review. Summary job: `check-ok` |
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
