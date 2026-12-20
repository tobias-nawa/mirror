# 0065: Problem types are URIs under the address of the repository

## Context

Every error of the API is a problem details object ([decision 0010](0010-admin-api-versioning.md),
[RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)). Its member `type` identifies the problem. RFC 9457 recommends an
absolute URI, allows one that does not resolve, and says that a client should not fetch it automatically
(section 3.1.1). A change of `type` for the same case is a breaking change of `/api/v1`.

Alternatives considered:

- `about:blank` with a `code` member. RFC 9457 then means "no semantics beyond the status code", and the code is an
  extension that clients may ignore.
- A domain of the project, `https://<domain>/problems/<code>`. The project has no domain.
- A page of the repository, one heading per code.

## Decision

Decision: the `type` of a problem is `https://github.com/tobias-nawa/mirror/blob/main/docs/use/api-problems.md#<code>`,
and it never changes within `/api/v1`, even when the repository or the page moves, because the URI is an identifier
that clients compare, and a page under that address explains the code to a person who opens it.

- The `code` member repeats the last part of `type`, so a script can switch on a short word.
- mirror never fetches the URI, and a client does not have to.
- The page [docs/use/api-problems.md](../use/api-problems.md) has one heading per code, and its anchors never change
  within `/api/v1`. A contract test fails when a code has no heading, or when a heading of `/api/v1` was renamed or
  removed.

## Consequences

- Every installation sends the same `type` for the same problem.
- If the repository moves, the old URIs stay the identifiers until `/api/v2`, and the page may then not resolve.
- A new code adds a heading to the page and a value to the extensible enum of the schema.

## Status

Accepted.
