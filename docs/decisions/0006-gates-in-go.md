# 0006: Gates are written in Go

## Context

The repository enforces its rules with automated gates: file and function size limits, headers, links, dependency pins,
commit and pull request text, and others. A language has to be chosen for them.

## Decision

Decision: write the gates in Go, under `tools/gates/`, because the repository should need no second language and no
second toolchain.

## Consequences

- Contributors need only the Go toolchain that the project already requires.
- Gates are tested like any other Go code.
- Gates that need a third-party tool, such as a scanner, call that tool and are subject to the dependency rules in
  [0001](0001-go-static-binary-few-dependencies.md).

## Status

Accepted.
