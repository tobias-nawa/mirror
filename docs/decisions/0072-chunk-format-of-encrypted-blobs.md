# 0072: Encrypted blobs are chunks of 64 KiB, sealed with AES-256-GCM under a key per file

## Context

[Decision 0026](0026-encrypt-blobs-from-private-upstreams.md) encrypts the blobs of upstreams that need credentials
and leaves three points to a record of their own: the format that splits a file into chunks, the key per file, and
what the hash checks read. The `AEAD` interface seals one message as a whole
([package cipher](https://pkg.go.dev/crypto/cipher#AEAD)), and a blob can have several GB. A read has to check and
decrypt the file as a stream, and a changed, cut, reordered, or swapped chunk has to fail.

The limits of GCM in [NIST SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf):

| Limit | Value | Section |
|---|---|---|
| Plain text of one seal | at most 2^39 - 256 bits, about 64 GiB | 5.2.1.1 |
| IV | 96 bits recommended | 5.2.1.1 |
| Uniqueness | the probability that one key seals two inputs with the same IV is at most 2^-32 | 8 |
| Deterministic IV | a fixed field and an invocation field; under one key, no two inputs share an invocation field | 8.2.1 |
| Seals per key | at most 2^32, for random IVs and for IVs that are not 96 bits | 8.3 |
| Tag | 128, 120, 112, 104, or 96 bits | 5.2.1.2 |

Alternatives considered:

- A random 96-bit nonce per chunk under the key of the store. The limit of section 8.3 counts every chunk of every
  file: 2^32 chunks of 64 KiB are 256 TiB written over the life of the key, and a repeated nonce is unlikely, not
  excluded.
- A random nonce prefix per file and a counter under the key of the store. Two files with the same prefix reuse every
  nonce, and the number of files has the same bound.
- A flag in the database that marks a blob as encrypted. It needs a migration, and the scrub reads files that have no
  database entry.

## Decision

Decision: an encrypted blob is a header of 49 bytes and then its content in chunks of 64 KiB, each sealed with
AES-256-GCM under a key that HKDF-SHA256 derives for this file from the key of the store and a random salt, with the
chunk index as the nonce and the index and a last-chunk flag in the associated data, because each GCM key then seals
one file once with nonces from a counter (the deterministic construction of section 8.2.1), the number of files has
no bound, and every chunk carries its file and its place.

| Part | Content |
|---|---|
| Header | the 16 ASCII bytes `mirror-blob-aead`, the version byte 1, and a salt of 32 bytes from `crypto/rand` |
| Key of the file | HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) with the key of the store as secret, the salt, the info `mirror blob chunk key v1`, and 32 bytes of output |
| Nonce of chunk `i` | 4 zero bytes (the fixed field), then `i` as a 64-bit big-endian number (the invocation field) |
| Associated data of chunk `i` | the header, `i` as a 64-bit big-endian number, and one byte: 1 for the last chunk, else 0 |
| Chunk `i` | the GCM seal of its content with the 16-byte tag |
| Sizes | every chunk but the last holds 65,536 bytes of content; the last holds 1 to 65,536 bytes, or 0 when the file is empty |
| Chunk count | at most 2^32, so a file has at most 256 TiB |

A reader accepts only the form the writer makes. What each change of a file does:

| Change | Result |
|---|---|
| A changed byte in a chunk or a tag | the tag of that chunk fails |
| A changed salt | the file gets another key, and the first chunk fails |
| A changed version byte | refused as an unknown version |
| A changed magic | the file is not in the format, and its bytes do not have the sha256 of its name |
| Two chunks swapped, a chunk removed or added twice | the index in the nonce and the associated data differs, and the chunk fails |
| A chunk from another blob | the other file has another key, and the chunk fails |
| A cut at a chunk boundary | the new last chunk was sealed with the flag 0, and it fails as the last chunk |
| A cut inside a chunk, a byte added | the last chunk fails |
| An empty last chunk after a full one | refused: the writer makes an empty chunk only for an empty file |
| Another key | the first chunk fails |

What the hash checks read:

- The name of a blob and its hash record are the sha256 of the content the upstream sent, encrypted or not.
- The read path, the scrub, and the move to quarantine read a file once. They hash the bytes on disk, and when the
  file starts with the magic, they also decrypt each chunk and hash the content.
- A file is the blob of its name when the content of a file that opened, or else the bytes on disk, have the sha256
  of the name. A public file that starts with the magic does not open and is served as its bytes.
- A serve reads the same open file again and opens each chunk again before it sends a byte of that chunk. A chunk
  that changed after the check fails the read, and the client gets a short response.
- A file that fails goes to quarantine under the sha256 of its content when it opened, and of its bytes on disk when
  it did not. The scrub checks it there by the same rule.

The key:

- The key of the store is 32 random bytes in the file `blob.key` in the folder of `database.key_file`, outside the
  storage folder.
- It is created and checked like the key file of the database: a regular file, not a link, of exactly 32 bytes, that
  only the user mirror runs as can read ([decision 0025](0025-windows-acl-with-x-sys.md)).
- An error names the file and never its folder or a byte of the key. The key prints as a redacted text in every
  format, also in JSON and in a log line.

## Consequences

- A lost or replaced key file: every encrypted blob fails its check, goes to quarantine, and is fetched again, as
  decision 0026 says. The alert of the mismatch says that the file is encrypted and does not open with the key.
- The format adds 49 bytes and 16 bytes per 64 KiB, 0.02% of the size.
- A serve of an encrypted blob decrypts the file twice: for the check and while it sends. A range request decrypts
  the chunks it touches, at most 64 KiB more at each end.
- `cipher.NewGCM` refuses to run in the FIPS 140-only mode of Go (`GODEBUG=fips140=only`), because the caller chooses
  the nonce. In that mode no encrypted blob can be written or read.
- A change of the format gets a new version byte and a new record. A reader keeps reading version 1.
- The package has tests for every change in the table above, a cut at every chunk boundary, and a fuzz target for the
  reader.

## Status

Accepted.
