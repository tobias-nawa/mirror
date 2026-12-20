# 0057: The audit log entries of every node are copied to the voting nodes

## Context

The audit log is a table in the database of each node ([decision 0027](0027-audit-log-in-the-database.md)). An entry
for a served file is written on the node that serves it, before the first byte is sent, and does not go through the
log of commands. Every entry carries the node id, a sequence number of that node, and the hash of the entry before it
of the same node. In a cluster, who pulled what is spread over the nodes.

Alternatives considered:

- A search asks every node at the time. No second copy. A node that is down cannot answer, and a lost disk or a node
  that was taken over loses or changes its entries without a trace elsewhere.
- Every entry goes through the log of commands. One order and a copy on every node. Every pull becomes a write on a
  majority, and a cut-off node could not write the entry it needs before it sends a file.
- Each node sends its entries to the voting nodes in the background.

## Decision

Decision: each node sends its audit log entries to every voting node over the cluster port, in the order of its chain,
and each voting node stores an entry only when it fits that chain, because a lost disk or a node that was taken over
then cannot erase or change who pulled what, and a pull never waits for another node.

- The copy runs on a connection of its own and resumes after the last entry the receiver holds.
- A voting node checks the hash of each entry and its link to the entry before it. An entry that does not fit stops
  the copy of that node and raises `audit-copy-broken`, which a person acknowledges.
- Entries that are not on a majority of the voting nodes after 10 minutes raise `audit-copy-behind`.
- A node that gets a vote copies the entries it lacks from the leader.
- A search on a voting node reads its own table; a search on another node is answered by the leader. A change to
  agreed state is in the chain of every node, and a search shows it once.
- The export of the audit log runs on a voting node and holds the chains of every node.

## Consequences

- The table already holds the chains of several nodes: the columns `node`, `seq`, and `prev_sha256` and their checks
  are in migration 0002.
- Each voting node stores the entries of the whole cluster. Its disk and its backups grow with the pulls of every node,
  and each copy is as secret as the database.
- A node that was taken over can still write false entries from then on, and can stop sending. The copies keep what it
  sent before, and the alerts show a stop.
- The list of alerts gets `audit-copy-behind` and `audit-copy-broken`.

## Status

Accepted.
