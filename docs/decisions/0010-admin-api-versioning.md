# 0010: Admin API versioned in the path, with an OpenAPI schema

## Context

The admin API is used by the web UI, the command line, and scripts. Clients need a stable contract and a way to learn
about changes.

## Decision

Decision: version the admin API in the path (`/api/v1`) and describe it with a hand-written OpenAPI 3.1 schema that is
the source of truth, because a written schema lets the contract be checked by tests instead of by reading code.

- The schema lives in `api/openapi.yaml`. It is not generated from code.
- Within a version, changes are additive only. A breaking change becomes a new version.
- Errors use RFC 9457 problem details (`application/problem+json`).

## Consequences

- A test can compare the routes in code with the schema.
- Package endpoints are not part of this API. They follow the protocol of each package type.

## Status

Accepted.
