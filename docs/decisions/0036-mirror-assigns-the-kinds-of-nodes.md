# 0036: mirror assigns the kinds of nodes from the number of nodes

## Context

In a cluster with a quorum ([decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md)) the nodes that
vote decide how many failures the cluster survives. Two voting nodes are worse than one: either failure stops
both. An operator who has to choose who votes can choose wrong, and a node that is removed by a timer can cost
changes.

Alternatives considered:

- The operator sets the kind of every node. Full control, and the operator has to know the rules of a quorum to
  run two machines safely.
- Every full node votes. Simple, but an even number of voting nodes adds a point of failure and no safety.

## Decision

Decision: mirror decides which full nodes vote, from the number of full nodes, because the safe sizes are few and
known, and the operator then needs one number: how many nodes the cluster can lose.

| Full nodes | Voting | Others | The cluster can lose |
|---|---|---|---|
| 1 | 1 | none | none |
| 2 | 1, the first node | 1 standby | the standby |
| 3 | 3 | none | any 1 |
| 4 | 3 | 1 standby | any 1 |
| 5 and more | 5 | standbys | any 2 |

- A standby is a full node that serves package requests and does not vote. It can take the place of a voting node.
- The number of voting nodes rests only at 1, 3, or 5. Seven is a setting.
- At the join the operator chooses only between a full node and a node that serves and never votes.
- Automatic: a new node catches up and gets its kind after it was healthy for a set time, and a node hands its
  vote over before planned maintenance.
- Always a person: issuing a join code, removing a node, lowering the number of voting nodes, and the recovery
  when the majority is lost for good.
- No timer removes a node or lowers the number of voting nodes.

## Consequences

- The screens show "can lose N nodes". The words for voting stay in a detail view.
- With two machines, a failure of the first node stops package requests on both until it is back. mirror says so
  after the second join. A third node removes that limit.
- A member that only votes, for sites with two machines, is a later and separate decision.
- The keys that a voting node needs live on up to five machines.

## Status

Accepted.
