# 0055: Nodes are known by a pinned key after an approved join, and the CA key lives on the voting nodes

## Context

A cluster has one CA, the CA of its first node ([decision 0019](0019-tls-on-by-default.md)), so clients trust one CA
certificate for every node. Its key signs the node certificates of the cluster port and the server certificates of
every node. A server certificate lives 30 days, and its key only in memory, so every node needs a signature at every
start and every 20 days. A client that trusts the CA trusts every certificate the key signs, so each copy of the key
is a place to steal it from. [Decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md) left open where the
key lives.

The quorum tolerates nodes that crash, not nodes that lie. A member that was taken over must not be able to pass as
another member, get a certificate for a name clients trust, or make other nodes serve a file the upstream never sent.
A join code alone proves only that someone read the file it was written to.

Alternatives considered for the CA key:

- One node holds the key and never hands it on. The fewest copies. When that node is lost, nobody can sign, and every
  client needs a new CA certificate.
- Every full node holds the key. A standby can take over at once. The key is on every full node, without a limit.
- The voting nodes hold the key. The leader is always a voting node and can always sign. At most five machines, or
  seven with `cluster.max_voters = 7` ([decision 0036](0036-mirror-assigns-the-kinds-of-nodes.md)).

Alternatives considered for the identity of a node: the CA signature alone, which any holder of the CA key can forge
for any node id; or a public key pinned in the agreed state at a join that a person approved.

Alternatives considered for the approval: the cluster side shows the fingerprint of the waiting node and the operator
compares it, which a hurried operator can approve without a look at the new machine; or the operator types the
fingerprint read off the new machine, and the cluster side never shows it.

## Decision

Decision: each node is known on the cluster port by a public key that is pinned in the agreed state at a join that a
person approved by typing its fingerprint, the leader signs only agreed names and checks every first sight of another node
against the upstream, and the CA key lives on the voting nodes, and on every full node while fewer than three nodes
vote, because a stolen CA key or a member that was taken over then cannot pass as another node, and the leader can
always sign while the key stays on at most the voting nodes.

Join and identity:

- A join code is bound to the first public key that uses it; a second key with the same code is refused. The new node
  prints the SHA-256 fingerprint of its public key. An operator reads it there and types the whole fingerprint on a
  node of the cluster with `mirror cluster approve <fingerprint>` or in the approval form of the terminal UI, within
  15 minutes.
- Before the approval the cluster side never shows the fingerprint of a waiting node, in the terminal UI,
  `mirror cluster status`, or a log. It shows that a join waits, the name and kind the node asked for, and whether a
  typed value matches.
- The new node receives no agreed state before the approval: no upstream credential, no user, no CA key.
- A side of the cluster port accepts the other for a member id only with the pinned public key of that member,
  whatever the CA signed. A removal takes the key out at its commit.

Certificates:

- The names of each node are agreed state. The approval of the join sets them, and a command on the host or an admin
  in the admin web UI changes them. The leader signs only for a member and only `cluster.name` and its agreed names,
  and writes every certificate it signs to the audit log.
- Node certificates start 1 hour before they are signed, as every certificate of `internal/certs` does: more than the
  20 seconds two nodes may differ, so a node whose clock is behind still connects and sees `clock-skew`.
- A node receives the CA key from the leader inside the TLS of the cluster port when it gets a vote, and deletes its
  file when it loses the vote. Serve-only nodes never hold it. A new node deletes the CA that it created at its first
  start when it joins.
- `mirror cluster rotate-ca` creates a new CA, and `--finish` moves every node to it, ends the nodes' trust in the old
  CA, and deletes the old key. The removal of a node that held the CA key, and a recovery, raise the critical alert
  `ca-rotation-needed` until the rotation is finished.
- Clients trust the old CA certificate until their operators remove it; `--finish` cannot end that. It asks the
  operator to type `clients updated` to confirm that every client has the new CA certificate and no longer the old
  one, and the alert says the same.
- A recovery on a node without the key needs the CA files of the cluster in its `tls.ca_dir`; without them it creates a
  new CA, and its prompt says that every client needs the new CA certificate.

First sights:

- A hash record or a publish time that a node other than the leader proposes is appended only after the leader
  fetched the upstream metadata itself and found the same hash and a publish time at most 1 hour away; for a hash of
  the source `first-download` ([decision 0042](0042-go-checksum-database.md)) the leader downloads the file. Two
  publish times up to 1 hour apart are agreed as the later one, the longer cooldown. Another hash, or publish times
  more than 1 hour apart, refuse the command and raise `first-sight-mismatch`.
- The leader checks before it appends, off the path of the commit, and checks at most 10 proposals and 100 MiB of
  downloads per second from each node; `cache.max_artifact_size` bounds each download. Further proposals wait at the
  node that made them, in a queue of at most 1000. A full queue, or a wait of 10 seconds, ends the pull with 503 and
  the reason code `first-sight-busy`.
- A node serves a file copied from a peer only after it checked it against the hash record and against upstream
  metadata that it fetched itself.

## Consequences

- A join takes a person on both machines, or one person who reads the fingerprint from one terminal into the other.
  The fingerprint has 64 hex characters, and copying it is the only way to approve.
- A first sight on a node other than the leader costs one more upstream request, and every voting node must reach
  every upstream. A node with more than 10 new versions a second, such as one that fills an empty cache, waits for
  the leader.
- A publish time can be up to 1 hour later than the one upstream stated first; the cooldown is that much longer.
- A voting node that was taken over is still trusted: as leader it can append any command and sign any agreed name.
  The quorum does not protect against it, and each voting node is protected like the CA key.
- A deleted file can stay readable on the disk. A machine that held the key is retired like one that held the database
  key, and the CA is rotated.
- A rotation needs every client to get the new CA certificate before `--finish`, and to drop the old one after it.
- `internal/certs` gets a way to hand the key to another voting node and to sign for another node. No exported function
  returns the key to other code.

## Status

Accepted.
