# 0001: Go, one static binary, few dependencies

## Context

mirror is a security tool whose purpose is to distrust dependencies. It must run on Linux, macOS, and Windows, and be
easy to install on a server without a toolchain.

## Decision

Decision: write mirror in Go and ship one static binary per operating system, built with `CGO_ENABLED=0`, for Linux,
macOS, and Windows, because a single binary without a C compiler or runtime is the smallest thing to install and audit.

Decision: use the Go standard library first, because every third-party dependency is attack surface that this project
exists to avoid. A new dependency needs all of these:

- an accepted issue,
- a pin by hash,
- a license entry,
- a decision record that says why the standard library is not enough.

## Consequences

- No cgo, so no C library can be linked. Choices such as the database driver must work in pure Go (see
  [0003](0003-sqlite-encrypted-store.md)).
- Code that would be shorter with a library is written against the standard library instead.
- Platform-specific behavior is limited to what pure Go supports on all three systems.

## Status

Accepted.
