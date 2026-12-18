# 0012: Releases come after local operation, reproducible and signed offline

## Context

The first goal is software that runs locally. Releases and installers add work and trust questions that are premature
before that.

## Decision

Decision: cut releases only after the software runs locally, because there is nothing to release before that. Releases
will be reproducible and signed offline with a hardware key, because users must be able to verify a binary without
trusting the build machine.

## Consequences

- No tag and no release exist until then. A tag ruleset will protect release tags from the start.
- Reproducible builds use `CGO_ENABLED=0` ([0001](0001-go-static-binary-few-dependencies.md)) and fixed build settings.
- The release process is documented before the first release.

## Status

Accepted.
