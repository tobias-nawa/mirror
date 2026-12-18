# 0026: Files from upstreams with credentials are stored encrypted

## Context

The database is encrypted ([decision 0003](0003-sqlite-encrypted-store.md)). The cached files are not. Files from a
public registry are not secret, but files from an upstream that needs credentials are private packages, and a backup
or a snapshot of the storage folder leaves the host.

Alternatives considered:

- No file is encrypted. Disk encryption by the operator covers a removed disk, not a backup.
- Every file is encrypted. Public packages are not secret, and every serve and every background check would decrypt
  every byte.

## Decision

Decision: mirror encrypts the stored files of upstreams that need credentials, with AES-GCM from the standard
library ([`crypto/cipher`](https://pkg.go.dev/crypto/cipher)), and stores all other files as they are, because a
copy of the storage folder without the key must not reveal a private package.

- The feature ships together with credentials for upstreams, not before.
- The format that splits a large file into chunks, the key per file, and what the hash checks read get their own
  decision record before any code.

## Consequences

- A second key file exists next to the database key. If it is lost, the encrypted files are fetched again and must
  match their hash records.
- The chunk format is security code of our own, with test vectors and a fuzz target.
- An attacker who is the service user or root on the running host has the key. This protects copies, not the host.
- Until the feature ships, mirror has no upstream with credentials.

## Status

Accepted.
