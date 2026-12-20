# 0043: The first publish time mirror sees for a version is kept for good

## Context

The cooldown counts from the publish time that the upstream states
([decision 0005](0005-default-cooldown.md)). The upstream writes that time, and it can state another time on a later
read: a registry that changes it, a proxy in between, or an attacker who controls the response. A later, earlier time
would end the cooldown of a version that mirror already holds back.

Maven has no publish time field. The repository layout serves files by path
([repository layout](https://maven.apache.org/repositories/layout.html)), and `maven-metadata.xml` has one
`lastUpdated` for all versions of an artifact
([repository metadata](https://maven.apache.org/repositories/metadata.html)).
An HTTP server sends the time a file last changed as `Last-Modified`
([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#name-last-modified)).

Alternatives considered:

- The newest time the upstream states. A changed time then changes the age of a version, in either direction.
- The time mirror first fetched a version. A new installation would then hold back every old version for the length of
  the cooldown.
- For Maven, `lastUpdated` of `maven-metadata.xml`: one time for every version of the artifact.
- For Maven, the time of the search index of the registry: it lags behind the repository by months.

## Decision

Decision: the first publish time mirror sees for a name and version is stored with its hash record and wins over every
later one, because an upstream or a proxy must not shorten a cooldown after the fact.

| Part | Rule |
|---|---|
| What is stored | the first publish time of a version; where a package type gives a time per file, as PyPI does with `upload-time`, the first time of each file |
| A later, different time from the upstream | does not change the stored time. mirror writes both times to the audit log and raises the alert `publish-time-changed` |
| A version first seen without a time | nothing is stored, and the version is blocked with `publish-time-missing`. The first time the upstream states later is the one stored |
| After eviction | the stored time stays, like the hash record ([decision 0011](0011-local-cache-and-safety-rules.md)) |
| Go modules | the `.info` file of a canonical version is fetched once and kept for good |
| Maven, publish time of a version | the `Last-Modified` of its POM, read with a `HEAD` request |
| Maven, publish time of another file | the `Last-Modified` of that file |
| Maven, a time before 2002-01-01 | counts as missing: blocked with `publish-time-missing`. The [Maven release history](https://maven.apache.org/docs/history.html) lists no release before 2002, and a server that does not know a date can send 1970, which would pass every cooldown |

## Consequences

- A registry that corrects a wrong publish time cannot correct it in mirror. The alert shows the difference, and an
  admin decides with an allow entry or an exemption.
- A Maven file added later to an old version starts its own cooldown, as a PyPI file does.
- Every first sight of a version writes the time into agreed state, next to the hash record.
- The publish time in Go `.info` is the commit time in the Go modules reference
  ([GOPROXY protocol](https://go.dev/ref/mod#goproxy-protocol)). Pinning it does not settle what the public proxy
  returns; that stays with the Go adapter.

## Status

Accepted.
