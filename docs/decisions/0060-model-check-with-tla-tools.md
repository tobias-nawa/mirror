# 0060: The design of cluster mode is model checked with the TLA+ tools

## Context

The tests of cluster mode come before its code, and they include a check of the design against the published
specification of Raft ([decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md)). That specification is
written in TLA+ ([ongardie/raft.tla](https://github.com/ongardie/raft.tla)). mirror adds parts it does not cover:
Pre-Vote, the step-down of a leader without a majority, the leadership transfer, the change of a vote in two steps,
and the serving rule of [decision 0037](0037-a-node-serves-only-with-a-fresh-confirmation.md), which has no published
specification.

Alternatives considered:

- An exhaustive search over a small model, written in Go. No new tool. It is a second model in our own code, and an
  error shared by the model and the implementation stays hidden.
- TLC, the model checker of the [TLA+ tools](https://github.com/tlaplus/tlaplus), for the published specification,
  and a search in Go for the serving rule. Two ways to check one design.
- TLC for the published specification and for every part mirror adds, written as an extension of it.

## Decision

Decision: the design is checked with TLC from the TLA+ tools, on the published specification extended by every part
that mirror adds, the serving rule with clocks up to 25% apart included, because the published specification can then
be checked as it is, and a checker with a long record finds errors in the design that our own search might share with
our code.

- The tools come as one Java archive from the releases of the TLA+ project, under the MIT license, pinned by its
  SHA-256 like the tools that are not Go modules ([decision 0013](0013-pinned-development-tools.md)). The Java
  runtime is pinned the same way.
- The check runs in CI when a model or the code of `internal/cluster` changes. `just ready` does not need Java.
- The models live in the repository next to the code they describe.

## Consequences

- CI and contributors who change a model need a Java runtime. Nobody else does.
- The tool is not linked into the binary. It is still a dependency of the project and gets an accepted issue, a hash
  pin, and a license entry with the first model.
- A model checks a design, not the Go code. The simulation and the history checks of decision 0033 test the code.

## Status

Accepted.
