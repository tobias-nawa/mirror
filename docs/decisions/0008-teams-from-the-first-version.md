# 0008: Teams from the first version

## Context

mirror is meant for teams that route all their dependencies through it. Adding users and roles later would change the
data model, the API, and every screen.

## Decision

Decision: support several users, roles, OIDC login, and scoped tokens from the first version, because retrofitting
access control into a finished design is harder and riskier than building it in.

- Login is required for the UI and the admin API by default.
- Tokens have scopes. Package clients and CI use their own tokens.

## Consequences

- Every admin action is attributable to a user or token and goes into the audit log.
- The OIDC library is an open decision. Any library needs the dependency steps in
  [0001](0001-go-static-binary-few-dependencies.md).
- The roles and their rights are described in a concept document.

## Status

Accepted.
