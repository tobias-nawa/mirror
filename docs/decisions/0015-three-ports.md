# 0015: Three ports for packages, users, and administration

## Context

[Decision 0004](0004-two-ports.md) put the web UI and the admin API on the admin port, which binds to loopback.
Readers and developers also need a web UI: to see why a version is blocked, to ask for an exemption, and to manage
their own tokens. Opening the admin port to every developer machine opens administration to the same network.

Alternatives considered:

- Open the admin port to the team and let the roles alone separate a developer from an admin.
- A read-only page on the repository port that a pull token can open. It gives the repository port a second job.
- A port of its own for each web UI and each API. The callers and their rights are the same on both ports of a pair,
  so this adds firewall rules and certificates and no separation.

## Decision

Decision: serve three separate HTTP servers from one binary, the repository port, the user port, and the admin port,
because the three groups of callers differ in trust and in network exposure, and the port that many machines reach
must not be able to change settings.

- The repository port serves the package endpoints for clients, as before.
- The user port serves the user web UI and the user API: what a reader or a developer may do. That is to see mirrors,
  packages, and decisions with their reasons, to get the client setup, to manage their own tokens, password, and
  sessions, and to ask for an exemption.
- The admin port serves the admin web UI and the admin API: everything, including what the user port offers.
- Routes that change policy, mirrors, users, login settings, or the tokens of other users exist only on the admin
  port. A test must check that they exist on neither of the other two ports.
- A web UI and its API share a port and are separated by path. Each of the two can be turned off on its own. A port
  with both turned off is not opened.
- Each port has its own router, address, TLS settings, and limits.

## Consequences

- The operator decides which port is reachable from where. A common setup opens the repository port and the user port
  to the team network and keeps the admin port on loopback or on a smaller network.
- A stolen password of an admin gives no way to change settings through the user port.
- Approving an exemption happens on the admin port, so a security admin must be able to reach it.
- The user API follows [decision 0010](0010-admin-api-versioning.md): versioned in the path, with an OpenAPI schema.
- Metrics and detailed health checks stay on the admin port. The other two ports have only a bare health endpoint.
- The port numbers are an open decision.
- This record replaces decision 0004.

## Status

Accepted.
