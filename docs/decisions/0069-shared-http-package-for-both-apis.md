# 0069: One shared package holds the HTTP code of the user API and the admin API

## Context

The user API (`internal/userapi`) and the admin API (`internal/adminapi`) answer in the same way
([the API concept](../concepts/08-api.md)): the same router answers an unknown path with `not-found`, a wrong method
with `method-not-allowed` and `Allow`, a request from another origin with `cross-origin`, and a panic with
`internal`; the same writer renders problem details (RFC 9457) with `WWW-Authenticate` and `Retry-After`; and each
route runs the same steps: the check of the caller, the query, the operation within its time limit, and the answer.

The layer table of [the architecture](../concepts/06-architecture.md#layer-rules) lets `userapi` import only
`service/user` and `adminapi` only `service/admin`, so the two packages cannot share this code through each other or
through the core.

Alternatives considered:

- The same code in both packages. Two copies of a security control drift apart: a fix of the cross-origin check or
  of the panic handling in one copy would leave the other port open.
- The code in `internal/server`. `server` owns listeners, TLS, limits, and the two bare routes, and must not know a
  route of an API. It would also gain the rules of problem details, which belong to the API.

## Decision

Decision: a package `internal/apihttp` holds the router, the writers of JSON and of problem details, and the steps of
one call for both APIs, and imports no package of mirror, because one copy of these controls cannot drift between the
ports, and a package without imports cannot call an operation or check a token for either API.

- `userapi` and `adminapi` may import `apihttp`. Each passes its own function that turns an error of the core into a
  problem, so the table of codes stays in the core.
- `apihttp` holds no route, no operation, and no table of problem codes.

## Consequences

- The tests of the router, the cross-origin check, and the problem writer run once, in `apihttp`.
- A change to how an API answers is one change for both ports.
- The layer table has a row `apihttp` that imports nothing, and the rows of `userapi` and `adminapi` name it.

## Status

Accepted.
