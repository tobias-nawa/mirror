# 0037: A node answers package requests only with a fresh confirmation of the leader

## Context

In a cluster ([decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md)) a change such as the block of
a package or a revoked token is in force when a majority has stored it. A node that is cut off does not get the
change. If it keeps answering package requests from its old state, the block does not hold on that node. Answering
a package request is reading, so a "read only" mode for such a node would be exactly that failure.

Alternatives considered:

- A node asks the leader before every batch of requests. No window at all, and every package request waits while a
  new leader is elected.
- A node serves from its own state for a long time without contact. Package requests continue through any failure,
  and a block may not hold for that whole time.

## Decision

Decision: a node answers a package request only while it holds a confirmation of the leader that is at most 5
seconds old by default, because that bounds the time in which a cut-off node acts on old state to a few seconds,
and package requests continue while a new leader is elected.

- A confirmation says: after this node asked, the leader exchanged messages with a majority in its term, and this
  node has applied every change up to the one the leader named.
- The age is measured on the node's own clock, from the moment it sent its question. Clocks of nodes need not be
  set alike.
- The length is one value for the whole cluster and part of the agreed state. An operator can set it, down to 0,
  which means a question for every batch of requests.
- Without a fresh confirmation the node decides no package request. A request that still reaches it gets an error
  with a reason code of its own. When no part of the cluster has a majority, no node answers package requests.
- The leader reports a change as in force on every node only when every node has confirmed it or its confirmation
  must have run out. Until then the screens show on how many nodes it is in force and when the others stop at the
  latest.

## Consequences

- With the default a cut-off node may act on old state for up to about 6 seconds, when its clock runs slower than
  the leader's. A machine that is paused and resumed can exceed that by the length of the confirmation.
- Availability of package requests equals availability of a majority. The recovery when a majority is lost for good
  is a command of a person.
- The argument that this rule is correct has to be checked with a model before code
  ([decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md), tests first).
- The policy model gets a first check "holds a fresh confirmation". A single node confirms itself.

## Status

Accepted. The value 0 and the bounds of the age are replaced by [0058](0058-bounds-of-the-serving-rule.md).
