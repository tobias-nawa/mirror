# Copyright the mirror contributors.
# SPDX-License-Identifier: MIT
#
# Developer commands. Overview: just
# The recipes need bash (Git Bash on Windows), git, and any Go from 1.21 on.

set shell := ["bash", "-euo", "pipefail", "-c"]

# The Go version is the `go` line of go.mod. The go command downloads exactly that toolchain and checks it against the
# checksum database, whatever Go is installed (some distributions set GOTOOLCHAIN=local, which would use theirs).
export GOTOOLCHAIN := "go" + `awk '$1 == "go" {print $2}' go.mod`
# One static binary per platform, no C compiler needed.
export CGO_ENABLED := "0"

exe := if os() == "windows" { ".exe" } else { "" }
bin := "work/bin/mirror" + exe
version := env("MIRROR_VERSION", "dev")
commit := `git rev-parse --short=12 HEAD 2>/dev/null || echo unknown`
ldflags := "-X main.version=" + version + " -X main.commit=" + commit
# The gates of tools/gates: every rule of AGENTS.md that a program can check.
gates := "go run ./tools/gates"
# Branch whose commits `just lint` compares yours against (origin/main, else main).
base := `git rev-parse --verify -q origin/main >/dev/null && echo origin/main || echo main`
# Platforms that `just build-all` and `just lint-all` cover.
platforms := "linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64"

# List recipes, in the order of the groups
[private]
default:
    @just --list --unsorted

# Build the binary into work/bin/
[group('build')]
build:
    go build -trimpath -ldflags "{{ldflags}}" -o {{bin}} ./cmd/mirror

# Build for every supported platform into work/dist/
[group('build')]
build-all:
    for p in {{platforms}}; do \
      os=${p%/*}; arch=${p#*/}; ext=""; [ "$os" = windows ] && ext=".exe"; \
      echo "build $p"; \
      GOOS=$os GOARCH=$arch go build -trimpath -ldflags "{{ldflags}}" -o "work/dist/mirror-$os-$arch$ext" ./cmd/mirror; \
    done

# Build, then run the binary: just run version
[group('build')]
run *args: build
    {{bin}} {{args}}

# Format the Go sources
[group('check')]
fmt:
    "$(go env GOROOT)/bin/gofmt" -w $(git ls-files -co --exclude-standard '*.go')

# Fast checks: formatting, go vet, the gates, your commit messages, and secrets in staged changes
[group('check')]
lint:
    @unformatted=$("$(go env GOROOT)/bin/gofmt" -l $(git ls-files -co --exclude-standard '*.go')); \
      if [ -n "$unformatted" ]; then echo "not formatted (run: just fmt):"; echo "$unformatted"; exit 1; fi
    go vet ./...
    {{gates}} all
    {{gates}} commits {{base}}..HEAD
    {{gates}} tool gitleaks git --pre-commit --staged --redact --no-banner

# lint, plus go vet for every supported platform, secrets in the whole history, known vulnerabilities, workflows
[group('check')]
lint-all: lint
    for p in {{platforms}}; do \
      echo "vet $p"; GOOS=${p%/*} GOARCH=${p#*/} go vet ./...; \
    done
    {{gates}} tool gitleaks git --redact --no-banner
    {{gates}} tool govulncheck ./...
    if ls .github/workflows/*.y*ml >/dev/null 2>&1; then {{gates}} tool actionlint; fi

# Write the skill copies from tools/agent_files/ into the three agent folders
[group('check')]
agents:
    {{gates}} agents-sync

# Audit the workflow files with zizmor, as CI does (needs python3; installs the hash-pinned wheel into work/zizmor)
[group('check')]
workflows:
    test -d work/zizmor || python3 -m venv work/zizmor
    work/zizmor/bin/pip install --quiet --disable-pip-version-check --require-hashes --no-deps --only-binary :all: -r tools/requirements.txt
    work/zizmor/bin/zizmor --no-progress --pedantic --strict-collection --offline .

# Run `just lint` before every commit and check every commit message (sets core.hooksPath for this clone)
[group('check')]
hooks:
    git config core.hooksPath .githooks

# Called by .githooks/commit-msg
[private]
commit-msg file:
    @{{gates}} commit-msg {{file}}

# Run the tests
[group('check')]
test:
    go test -count=1 ./...

# lint and test: run this before every pull request
[group('check')]
ready: lint test

# Run every fuzz target for a number of seconds each: just fuzz 60
[group('check')]
fuzz seconds="30":
    found=0; \
    for pkg in $(go list ./...); do \
      for target in $(go test -list '^Fuzz' "$pkg" | grep '^Fuzz' || true); do \
        found=1; echo "fuzz $pkg $target"; \
        go test -run '^$' -fuzz "^$target\$" -fuzztime "{{seconds}}s" "$pkg"; \
      done; \
    done; \
    if [ "$found" = 0 ]; then echo "no fuzz targets yet"; fi

# Statement coverage of the tests, total in the last line
[group('check')]
coverage:
    mkdir -p work
    go test -count=1 -coverprofile=work/coverage.out ./...
    go tool cover -func=work/coverage.out | tail -n 1
