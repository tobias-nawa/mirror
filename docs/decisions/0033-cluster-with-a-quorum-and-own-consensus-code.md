# 0033: Cluster mode uses a quorum, with consensus code of our own

## Context

Several nodes of mirror can work together, so that package requests are still answered when a node fails. The nodes
must agree on the policy, the tokens, and the hash records. A node that missed a change, for example the block of a
package or a revoked token, must not go on as if nothing had happened.

An installation needs nothing beside the one program ([decision 0032](0032-built-in-database-only.md)), and every
dependency needs a reason ([decision 0001](0001-go-static-binary-few-dependencies.md)).

Alternatives considered:

- One node holds the shared state, the others copy it, and a person names a new holder when the first one fails.
  Less code. A wrong step of that person gives two holders at once, and no change is possible until a person acts.
- A third-party module for the consensus algorithm. The algorithm would arrive tested. It adds modules to the
  binary, most of them not the algorithm, in a project that exists to distrust dependencies.

## Decision

Decision: the nodes agree through a quorum with the [Raft algorithm](https://raft.github.io/raft.pdf), implemented
in mirror on the standard library, because the majority rule keeps two leaders from existing and changes the leader
without a person, and code of our own that is limited to what mirror needs adds no dependency.

- A change to the shared state is in force when a majority of the voting nodes has stored it.
- The implementation covers what mirror needs and no more: one group of nodes, a small state that changes when a
  person acts or a new package version is seen, and the database of a node as the snapshot.
- The tests come before the code: a simulation with a network and a clock under the control of the test, with
  crashes between any two writes, lost, repeated, and reordered messages, and split networks; a check of the
  recorded histories; and a check of the design against the
  [published specification](https://github.com/ongardie/raft.tla) of the algorithm.

## Consequences

- No new module in the binary.
- mirror owns code whose mistakes show only in rare cases, such as a crash in the middle of a write or a split
  network. The simulation and the fault tests are part of the feature and never optional.
- More work before the first version with a cluster than with a module.
- A cluster can change its state only while a majority of the voting nodes is reachable.
- Separate decisions: when a node may answer a package request, the kinds and the number of nodes, the port
  between nodes, and where the keys of the certificate authority live.

## Status

Accepted.
