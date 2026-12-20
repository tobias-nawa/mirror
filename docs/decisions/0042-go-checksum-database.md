# 0042: mirror checks every Go module against the checksum database, and the go command checks it too

## Context

The GOPROXY protocol serves `.info`, `.mod`, and `.zip` files and no hash
([Go modules reference](https://go.dev/ref/mod#goproxy-protocol)). The only upstream hash of a public Go module is the
`go.sum` line in the checksum database: `h1:` followed by the SHA-256 of a sorted list of the SHA-256 values of the
files inside the zip ([dirhash](https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash#Hash1)). A lookup returns the
record with a signed tree head, and a record may only be used after an inclusion proof against that tree head and a
consistency proof against the tree heads seen before ([checksum database](https://go.dev/ref/mod#checksum-database)).

A proxy can also serve the checksum database. The `go` command asks `<proxy>/sumdb/<name>/supported` first: on 200 it
reads the database through the proxy only, on 404 or 410 it connects to the database itself
([design of the checksum database](https://go.googlesource.com/proposal/+/master/design/25530-sumdb.md)).

A private module is not in the public database. `GONOSUMDB` names the module path prefixes that the `go` command does
not look up; `GOPRIVATE` sets both `GONOSUMDB` and `GONOPROXY`, and a module under `GONOPROXY` is fetched from its
repository, not from a proxy ([environment variables](https://go.dev/ref/mod#environment-variables),
[private proxy serving all modules](https://go.dev/ref/mod#private-module-proxy-all)).

Alternatives considered:

- mirror serves the checksum database to clients (200 on `supported`). Then the `go` command and mirror check the same
  answer from the same place, and one fault in mirror passes both checks.
- mirror does not check the database and leaves it to the `go` command. A client with `GONOSUMDB`, `GOPRIVATE`, or
  `GOSUMDB=off` then gets a module that nobody checked, and rule 1 of AGENTS.md has no upstream hash to check against.
- Own code for the signed note and the tree proofs. That is cryptographic code of our own for a format that the Go
  team maintains.

## Decision

Decision: mirror answers 404 on `/sumdb/<name>/supported`, so the `go` command checks `sum.golang.org` itself, and
mirror checks the same records for every module it serves, because two independent checks catch a fault that one of
them has.

| Part | Rule |
|---|---|
| Upstream hash of a public Go module | the `h1:` lines of the checksum database for the zip and for `go.mod`; without a verified record the file has no upstream hash and is blocked by check 4 of the [policy model](../concepts/04-policy-model.md#order-of-checks) |
| Signed note and tree proofs | verified with [`golang.org/x/mod/sumdb/note`](https://pkg.go.dev/golang.org/x/mod/sumdb/note) and [`golang.org/x/mod/sumdb/tlog`](https://pkg.go.dev/golang.org/x/mod/sumdb/tlog), maintained by the Go team, BSD-3-Clause. Both import only the standard library and each other. mirror stores the last tree head it verified and checks every new one for consistency with it |
| `h1:` hash of a zip | own code in `internal/archive`, about 40 lines, read in memory with the limits of [decision 0021](0021-archives-read-in-memory.md) |
| Private module: under a declared private namespace, or from an upstream with credentials | never looked up in the checksum database. Its hash record is the `h1:` hash of its first download (trust on first use). The audit log records that download with the time and the user or token of the request that caused it. The hash record is never replaced. A later download with another hash is a `hash-mismatch` like any other |
| Client setup for private modules | `GONOSUMDB` with the private namespaces only, and `GOSUMDB` unchanged. Not `GOPRIVATE`, because it also sets `GONOPROXY`, and the `go` command then fetches those modules past mirror |
| Networks without outbound access | planned: mirror serves only checksum database records that it has verified. Until then the `go` command needs to reach `sum.golang.org` |

## Consequences

- A client reaches `sum.golang.org` in addition to mirror. The client setup adds the CA of mirror to the trust store
  of the system and does not replace that store, so that the `go` command still trusts `sum.golang.org`.
- A record that fails the signature check or a proof is not used. Separate reason codes for an invalid and an
  unverifiable record are the matter of issue #87.
- The first download of a private module decides its hash. A module that was changed before mirror first saw it is
  recorded as changed; the audit log entry says who caused that download and when.
- `golang.org/x/mod` becomes a dependency. It comes with the code that uses it, with its own issue, hash pin, and
  license entry. Its `go.mod` requires `golang.org/x/tools`, which neither package imports; the dependency review of
  that issue checks what this adds to `go.sum`.
- The values of the archive limits for a Go zip are set with the Go adapter (issue #33). The `go` command refuses a
  module zip over 500 MiB ([`zip.MaxZipFile`](https://pkg.go.dev/golang.org/x/mod/zip#pkg-constants)).
- Serving verified records to networks without outbound access needs its own issue.

## Status

Accepted.
