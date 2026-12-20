# 0055: The key of the CA lives on the voting nodes of a cluster

## Context

A cluster has one CA, the CA of its first node ([decision 0019](0019-tls-on-by-default.md)), so clients trust one CA
certificate for every node. Its key signs the node certificates of the cluster port and the server certificates of
every node. A server certificate lives 30 days, and its key only in memory, so every node needs a signature at every
start and every 20 days. A client that trusts the CA trusts every certificate the key signs, so each copy of the key
is a place to steal it from. [Decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md) left open where the
key lives.

Alternatives considered:

- One node holds the key and never hands it on. The fewest copies. When that node is lost, nobody can sign, and every
  client needs a new CA certificate.
- Every full node holds the key. A standby can take over at once, and a recovery on any full node keeps the CA. The
  key is on every full node, without a limit.
- The voting nodes hold the key. The leader is always a voting node and can always sign. At most five machines, or
  seven with `cluster.max_voters = 7` ([decision 0036](0036-mirror-assigns-the-kinds-of-nodes.md)). In a cluster of
  two full nodes the standby is the only node a recovery can run on, and it would have no key.

## Decision

Decision: the CA key lives on the voting nodes, and on every full node while fewer than three nodes vote, because the
leader then always holds it, the number of copies stays at the number of voting nodes, and a cluster of two full nodes
keeps the key on the node that a recovery runs on.

- A node receives the key from the leader inside the TLS of the cluster port when it gets a vote, and deletes its file
  when it loses the vote. Serve-only nodes never hold it.
- A node without the key gets its node certificate and its server certificate from the leader. The leader signs only
  for a member, only the names of `cluster.name` and the `tls.names` of that node, and writes every certificate it
  signs to the audit log.
- A new node deletes the CA that it created at its first start when it joins.
- A recovery on a node without the key needs the CA files of the cluster in its `tls.ca_dir`; without them it creates a
  new CA, and its prompt says that every client needs the new CA certificate.

## Consequences

- The key leaves the host it was created on. It moves only over mutual TLS between members, to a node that just got a
  vote.
- A deleted file can stay readable on the disk. A machine that held the key is retired like one that held the database
  key.
- A node that was taken over can ask the leader for a certificate for any name it puts in its `tls.names`. The audit
  log shows each one; name constraints on the CA (issue #101) would limit them.
- A recovery after the loss of every voting node of a cluster with standbys needs a backup of the CA files, or a new CA
  for every client.
- `internal/certs` gets a way to hand the key to another voting node and to sign for another node. No exported function
  returns the key to other code.

## Status

Accepted.
