# 0004: Two separate ports for packages and administration

## Context

Package clients (developer machines and CI) need read access to packages. Administrators need to change policy, users,
and tokens. These two groups have different trust levels and different network exposure.

## Decision

Decision: serve two separate HTTP servers from one binary, because administration must never be reachable through the
interface that package clients use.

- The repository port serves the package endpoints for clients.
- The admin port serves the admin API and the web UI.
- The admin port binds to loopback (`127.0.0.1`) by default.
- Admin routes never exist on the repository port. A test must check this.
- Each port has its own router, so TLS settings, limits, and firewall rules can differ.

## Consequences

- Metrics and detailed health checks live on the admin port. The repository port has only a bare health endpoint.
- Exposing the admin port beyond loopback is an explicit operator choice.
- The port numbers are an open decision.

## Status

Superseded by [0015](0015-three-ports.md).
