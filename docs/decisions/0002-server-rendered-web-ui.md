# 0002: Server-rendered web UI with Go templates and htmx

## Context

mirror needs a web UI for administration. A JavaScript build chain would add a large tree of third-party packages to a
project that tries to keep its dependencies small.

## Decision

Decision: render the web UI on the server with Go templates (`html/template`) and htmx, because this needs no
JavaScript build chain and no npm packages.

- htmx is vendored as one file in the repository and pinned by hash.
- The UI can be turned off. When it is off, its routes are not registered.

## Consequences

- Templates and static files are embedded in the binary.
- The UI has no code path of its own: it uses the same service layer as the admin API and the command line.
- Interactive behavior is limited to what htmx and server-rendered fragments provide.
- Updating htmx means replacing one file and its hash, which needs a decision record under
  [0001](0001-go-static-binary-few-dependencies.md).

## Status

Accepted.
