# 0025: File permissions on Windows are set and read with golang.org/x/sys

## Context

The storage folder, the key files, and the files of the certificate authority must be readable by the service user
only. On Linux and macOS that is a file mode, and mirror refuses to start when it is wrong. Windows has access
control lists instead, and the standard library can neither set nor read them.

Alternatives considered:

- The installer runs the system tool for access control lists. No dependency, but the check at every start would
  have to parse the text output of a tool.
- Calls into the system library through `syscall`. No dependency, but unsafe code of our own.

## Decision

Decision: mirror sets and reads access control lists on Windows with
[`golang.org/x/sys/windows`](https://pkg.go.dev/golang.org/x/sys/windows), because the check at start has to read
the list and not only set it, and a pinned module of the Go project is easier to review than unsafe code of our own.

## Consequences

- One dependency, `golang.org/x/sys`, with a pin and a license entry
  ([decision 0001](0001-go-static-binary-few-dependencies.md)). The database module already requires the same
  module ([decision 0003](0003-sqlite-encrypted-store.md)), so the build gets no further module.
- The code is in a file for Windows only, with a twin for the other systems, and is tested on Windows.
- The Windows service uses the same module.

## Status

Accepted.
