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
| `just lint` | checks formatting and runs `go vet` |
| `just lint-all` | `lint`, plus `go vet` for every supported platform |
| `just test` | runs the tests |
| `just ready` | `lint` and `test`; run it before every pull request |
| `just fuzz 60` | runs every fuzz target for 60 seconds each |
| `just coverage` | prints the statement coverage |

Everything a recipe writes goes to `work/`, which git ignores. Put your own scratch files in `work/tmp/`.

## Layout

| Path | Content |
|---|---|
| `cmd/mirror/` | the command line and `main` |
| `internal/` | the packages of the server (not there yet) |
| `tools/gates/` | checks that enforce the rules of `AGENTS.md` (not there yet) |
| `docs/` | concepts, screens, decisions, and guides |
