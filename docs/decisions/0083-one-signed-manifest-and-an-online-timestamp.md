# 0083: One release manifest signed offline, and a timestamp signed online

## Context

The install scripts of issue #266 check a signed `SHA256SUMS`, and `mirror update` needs signed release information
with a version, a sequence number, and file hashes (issue #105). Two signed files would mean two signatures by the
maintainer per release and two formats to check.

A check of "is this the newest release" needs a date that ends: without one, whoever controls the download can keep
serving an old release with its valid signature. A date that ends in the manifest itself means that the maintainer
signs again with the offline key at a fixed rhythm, also when nothing was released.

The format of the signature is SSHSIG ([PROTOCOL.sshsig](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig)),
which `ssh-keygen -Y verify` checks on Linux, macOS, and Windows. Go checks an Ed25519 SSHSIG signature with
`encoding/base64`, `crypto/sha512`, and `crypto/ed25519` of the standard library, with a parser of the wire format
of a few dozen lines ([RFC 4251, section 5](https://www.rfc-editor.org/rfc/rfc4251#section-5),
[RFC 8709](https://www.rfc-editor.org/rfc/rfc8709), [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)).

Alternatives considered:

- Keep the signed `SHA256SUMS` and add a signed manifest. Two signatures per release, and two namespaces, so that one
  signature cannot pass for the other.
- An expiry date in the manifest. Freshness then needs the offline key every few weeks, a step that is easy to miss,
  and a missed one stops every update check.
- No freshness at all. An old release served as the newest one passes every check.

## Decision

Decision: each release has one manifest, `release-manifest`, signed once by the offline release key in the namespace
`mirror-release`, and its freshness comes from `release-timestamp`, signed every day by an online timestamp key in the
namespace `mirror-release-timestamp`, because the maintainer then signs each release once, and a stolen online key
can only hold an installation on an old release, never make it install a file.

- The manifest holds the version, the channel, a sequence number that never goes down, the release date, the schema
  of the database, optional revocations of a release key, and the name, size, and SHA-256 of every file of the
  release. It has no expiry. The format is in [updates](../concepts/15-updates.md#the-release-manifest).
- The timestamp holds the sequence number and the SHA-256 of the newest manifest, and an expiry 7 days after it was
  signed. A scheduled job of the release workflow signs a new one every day.
- The timestamp key vouches for no file. A missing, expired, or mismatched timestamp makes the newest release
  "unknown": the daily check raises an alert, and a release with a valid manifest can still be installed. Only a
  person on a terminal confirms that; `--yes` does not answer the question, so a run without a terminal refuses
  and names `--version <tag>`, as the install scripts do.
- The install scripts and `mirror update` check the same manifest. This replaces the signed `SHA256SUMS` of
  decision 0080 (pull request #280); the scripts move to the manifest in a follow-up pull request.
- mirror checks both signatures with the Go standard library only. The release keys are `ssh-ed25519` or
  `sk-ssh-ed25519` (issue #46); the timestamp key is `ssh-ed25519`, because a job without a person signs with it.
- Two release keys, a main and a spare, and the timestamp keys are compiled into the binary and written into the
  scripts. A manifest signed by the spare key may revoke the main key; it is accepted below the highest sequence
  number seen, and it installs nothing. Accepting it sets the stored highest sequence number to its own, because the
  higher numbers seen before may come from the revoked key and would refuse every later manifest of the spare key.
- Any other `revoke` line naming a key of the binary refuses the manifest, so the main key cannot revoke the spare
  key. A `revoke` line naming no key of the binary has no effect, because the rotation manifest that carries it
  stays the newest one after the rotation; a replayed one fails the sequence check.

## Consequences

- The maintainer signs once per release. The release workflow keeps a signing secret, which can freeze updates
  when it is stolen; a new timestamp key comes with the next release.
- An installation that cannot reach the timestamp for 7 days reports the newest release as unknown.
- `mirror update --version <tag>` skips the sequence number and the freshness, never the signature, the revocations,
  or the file hashes.
- A new release key or timestamp key reaches an installation only through a new binary and new scripts.

## Status

Accepted.
