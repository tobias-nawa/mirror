# 0062: A person gives the vote of a failed voting node to a standby

## Context

mirror decides which full nodes vote ([decision 0036](0036-mirror-assigns-the-kinds-of-nodes.md)). When a voting node
fails, the cluster can lose one node fewer until it is back. A standby could take its vote, but the change of the
voting nodes runs while one of them is down, the case in which membership changes are hardest to get right. Decision
0036 lets no timer remove a node or lower the number of voting nodes, and did not say who replaces a failed one.

Alternatives considered:

- mirror gives the vote to a standby by itself after a set time. The cluster gets its margin back at night without a
  person. A node that is slow or cut off for a while loses its vote, the voting nodes change more often, and each
  change is code that runs only in failure cases.
- A person confirms the replacement with a command.

## Decision

Decision: the vote of a failed voting node goes to a standby only when a person runs `mirror cluster replace <node>`,
because a wrong automatic change of the voting nodes can stop package requests for the whole cluster, while the
cluster keeps serving until the person acts, and `cluster-no-spare` calls that person.

- The failed node loses its vote first and stays a member as a standby; then the standby that was healthy longest gets
  the vote. In this order only the voting nodes that are left must be up during the change.
- The command is refused when the voting nodes left and reachable are no majority of the set without the failed node,
  when no standby has caught up, or when the failed node answered within the last election timeout.
- A failed node that comes back is a standby and catches up from the log, without a join code.

## Consequences

- With three voting nodes and one failed, the cluster can lose no further node until a person acts. With five, it can
  lose one more.
- An automatic replacement later needs a new record and a model check of its own.

## Status

Accepted.
