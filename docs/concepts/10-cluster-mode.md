# Cluster mode

How several nodes of mirror agree on one state, when a node may answer a package request, how nodes join and leave,
and what an operator sees and types. This is the planned design: no cluster code exists yet, and a single node
confirms itself (`internal/service`). The terms are those of `docs/concepts/01-overview.md` and the
[terms below](#terms).

```sh
# on a node of the cluster, as an operator of the host
mirror cluster port open 192.0.2.11            # open the cluster port, 10477, on this address
mirror cluster add --output join.code          # write a join code with mode 0600; it works for 15 minutes
# on the new machine: mirror serve runs with an empty database
mirror cluster join 192.0.2.11:10477 --code-file join.code   # prints the fingerprint of its node key
# back on the node of the cluster: type the fingerprint that the new machine printed
mirror cluster approve 9f2c41d07a3b5e18c6d2f0a47b93e15c28d64f0a1b7e3c95d40f2a6b8e1c7d35
mirror cluster status                          # nodes, kinds, versions, and how many nodes the cluster can lose
```

A single node is a cluster of one ([decision 0033](../decisions/0033-cluster-with-a-quorum-and-own-consensus-code.md)).
It confirms itself without a message, its log has one member, and its status shows the cluster block. The rules on
this page hold there too. The terminal UI page is in [`docs/screens/tui-cluster.md`](../screens/tui-cluster.md).

## Terms

| Term | Meaning |
|---|---|
| node | One running mirror with its own database, key file, and storage folder ([decision 0032](../decisions/0032-built-in-database-only.md)). |
| full node | A node that may vote and lead. The default at the join. |
| serve-only node | A node that serves package requests and both web UIs and never votes, leads, or gets a vote. Chosen at the join with `--serve-only`. |
| voting node | A full node that votes in elections and counts for the majority. mirror chooses them. Screens show them as leader and follower; the word "voting" stays in the detail view. |
| leader | The voting node that orders every change in its term. At most one exists per term. |
| follower | A voting node that is not the leader. |
| standby | A full node that serves and does not vote now. It can take the place of a voting node. |
| majority | More than half of the voting nodes: 1 of 1, 2 of 3, 3 of 5. |
| can lose N nodes | How many nodes, any of them, can fail at the same time while package requests continue. The number an operator reads first. |
| log | The ordered list of commands that change agreed state. A command is committed when a majority stored it. |
| confirmation | The leader's answer to a node: after the question arrived, the leader exchanged messages with a majority in its term, and the node may decide once it applied every command up to the one the leader named ([decision 0037](../decisions/0037-a-node-serves-only-with-a-fresh-confirmation.md)). |
| join code | A one-time secret that lets one new machine ask to join. A person issues it; it works for 15 minutes. |
| node key | The key pair a node creates at the join. Its public key is pinned in the agreed state, and a person approves it by typing its fingerprint. |
| cluster port | Port 10477, between nodes only. Closed until an operator opens it ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)). |
| cluster version | A number in the agreed state that says which command kinds, messages, and formats the nodes may use ([decision 0059](../decisions/0059-cluster-version-raised-by-a-person.md)). |
| drain | Taking a node out of service and stopping it: not ready first, then leadership and vote handed over, then listeners closed, then running transfers finished, then the process exits. |
| failover address | One IP address that the cluster moves to a node that may serve. Linux only, off by default ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)). |

## Kinds and number of nodes

The operator chooses one thing at the join: a full node or a serve-only node. mirror decides which full nodes vote,
from the number of full nodes ([decision 0036](../decisions/0036-mirror-assigns-the-kinds-of-nodes.md)).

| Full nodes | Voting nodes | Standbys | The cluster can lose |
|---|---|---|---|
| 1 | 1 | none | none |
| 2 | 1, the first node | 1 | the standby |
| 3 | 3 | none | any 1 |
| 4 | 3 | 1 | any 1 |
| 5 and more | 5 | the others | any 2 |

- Serve-only nodes can be added at every size. They change no column, and each one stops when it is cut off.
- The number of voting nodes rests only at 1, 3, or 5, or 7 with `cluster.max_voters = 7`. An even number exists only
  between the two steps of one change. Such a change starts only when every node in it is healthy; the one exception
  is the [replacement of a failed voting node](#replacing-a-failed-voting-node).
- With two full nodes, a failure of the first node stops package requests on both until it is back. The join command
  prints this after the second join. A third full node removes the limit.
- No member only votes. A site with two machines runs two full nodes, or adds a third full node to lose any one.
- mirror gives the votes to the full nodes that were healthy longest. `mirror drain` moves a vote away before
  maintenance.

| Step | Who |
|---|---|
| A new node catches up: a full copy of the agreed state at one index, then the log after it | mirror |
| A full node gets a vote: caught up, healthy for `cluster.promote_after` (30 s), on a release that runs with the cluster version, and the table asks for one more voting node. One change at a time. | mirror |
| A node hands its leadership and its vote over before planned maintenance. Both nodes are up; a failed step changes nothing. | mirror, started by `mirror drain` |
| Issue a join code, and approve the join by typing the fingerprint of the node key | a person |
| Remove a node | a person |
| Give the vote of a failed voting node to a standby | a person, with `mirror cluster replace` ([decision 0062](../decisions/0062-failed-voting-node-replaced-by-a-person.md)) |
| Lower the number of voting nodes. It follows only from a removal or from `cluster.max_voters`. | a person |
| Recover when the majority is lost for good | a person, on the machine |

No timer removes a node, takes a vote from a node, or lowers the number of voting nodes. A wrong automatic step can
stop package requests. It cannot make a node serve old state, because the [serving rule](#the-serving-rule) holds on
every kind of node.

### Replacing a failed voting node

A voting node that is down leaves the cluster able to lose one node fewer, and `cluster-no-spare` is raised. When a
standby exists, a person gives the vote to it
([decision 0062](../decisions/0062-failed-voting-node-replaced-by-a-person.md)):

1. `mirror cluster replace <node>` names the failed node, its last contact, the standby that gets the vote, and how
   many nodes the cluster can lose afterwards, and asks for the node name to be typed.
2. The failed node loses its vote and stays a member as a standby. Then the standby that was healthy longest gets the
   vote. In this order only the voting nodes that are left must be up during the change, two of them with three
   voting nodes.
3. A failed node that comes back is a standby and catches up from the log. It needs no join code.

The command is refused when the voting nodes left and reachable are no majority of the set without the failed node,
when no standby has caught up, or when the node answered within the last election timeout.

## Joining

| Step | Where | What happens |
|---|---|---|
| 1 | a node of the cluster | `mirror cluster port open <address> [--port <n>]` opens the cluster port, 10477 by default, without a restart. The change is written to the audit log (`cluster.port-open`) and raises the alert `cluster-port-open`. Address and port are node state and stay open across restarts. A port of the config file that equals the open cluster port stops a start or a reload. |
| 2 | a node of the cluster | `mirror cluster add [--serve-only] [--output <file>]` writes a join code once: to the file, created with mode 0600 and never overwritten, or to stdout. The code holds the cluster id, the cluster port addresses of the voting nodes, the SHA-256 fingerprint of the CA certificate, and a random secret of 32 bytes. The hash of the secret, the kind of node, and the time it was issued go through the log. |
| 3 | the new machine | A fresh installation: `mirror serve` runs with an empty database, no user, no token, no mirror. A node with agreed state of its own refuses to join, because the join replaces that state. |
| 4 | the new machine | `mirror cluster join <address> --code-file <file>` reads the code from a file that group and others cannot read; a flag would show it in the process list and the shell history. The node accepts the connection only when the CA certificate behind the address has the fingerprint from the code. It creates its node key, prints the SHA-256 fingerprint of the public key, and waits. |
| 5 | the leader | The node at the address passes the code, the public key of the new node, and the names of its `tls.names` to the leader. The leader checks that the code is unused and less than 15 minutes old and appends one command: the code is bound to that public key, and a join of the kind of the code waits for approval. |
| 6 | a node of the cluster | An operator reads the fingerprint off the new machine and types it with `mirror cluster approve <fingerprint>` or in the approval form of the terminal UI. Both take only the whole fingerprint, 64 hex characters. Before the approval the cluster side never shows the fingerprint of a waiting node: not in the terminal UI, not in `mirror cluster status`, and not in a log. It shows that a join waits, with the name and kind the node asked for and the time left, and whether the typed value matches. So the approval works only with the value from the new machine, and a join that a stolen code started fails against it. The approval shows the names the node asked for; they become its agreed names. The leader appends one command: a node with a new random id, its public key, its names, and its kind is a member. After the commit it signs the node certificate. |
| 7 | the new node | It receives the full copy, then the log. Before the approval it receives no agreed state: no upstream credential, no user, and no CA key. It replaces the CA certificate that it created at its first start with that of the cluster and deletes the CA key it created. It opens its repository and user listeners only when it holds a fresh confirmation and a server certificate from the CA of the cluster, so it never serves a half-loaded state. |
| 8 | mirror | After `cluster.promote_after` the new node gets its kind by the table above. |

- A join code works once, for the first public key that uses it. The log decides that, also when two nodes use the
  same code at the same moment; a second public key is refused. 15 minutes is fixed; an unused code needs no cleanup,
  because its age is evaluated when it is read.
- A join that is not approved within 15 minutes after the code was used is refused, and the code stays used.
- A used or expired code is refused with that reason. Every attempt and every approval is in the audit log; an entry
  of a waiting join names the node and the kind it asked for, and the fingerprint only after the approval.
- A typed value that matches no waiting join is refused and written to the audit log; the waiting join stays.
- A node id is random and never used twice. A machine that was removed, lost its disk, or was restored from a backup
  joins again as a new node with a new code ([architecture](06-architecture.md#agreed-state-and-node-state)).

### Certificates and keys

[Decision 0055](../decisions/0055-node-keys-joins-and-the-ca-key.md):

- One CA for the whole cluster: the CA of the first node ([decision 0019](../decisions/0019-tls-on-by-default.md)).
  Clients trust one CA certificate for every node.
- Every connection on the cluster port is mutual TLS 1.3. Each node has a node key that it creates at the join and
  that never leaves it. Its public key is pinned in the member entry of the agreed state. A side accepts the other for
  a member id only when the certificate carries the pinned public key of that member, whatever the CA signed. A
  removal takes the pinned key out at its commit, and every node that applied it refuses the removed node. The cluster
  port does not verify node certificates against the CA of mirror, which may sign only for TLS servers (extended key
  usage `serverAuth`, [decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md)): the pinned node key
  is the check.
- The server certificate of every node carries `cluster.name` and the agreed names of that node, so a client that
  reaches any node through the load balancer or the failover address sees a valid name. The approval of the join sets
  the names; `mirror cluster names <node> <name>...` on the host, or an admin in the admin web UI, changes them. The
  leader never signs another name. A `tls.names` in the file of a member that differs from its agreed names raises
  `config-differs`.
- The CA may sign only for the `tls.names` of the first node at its first start and the names below them
  ([decision 0073](../decisions/0073-ca-limited-to-the-names-it-serves.md)). The operator lists `cluster.name` there
  and names the nodes below it. The leader refuses to agree a name outside these constraints, at a join and with
  `mirror cluster names`.
- A port with the operator's certificate (`<port>.tls = "certificate"`) needs `cluster.name` in it;
  `mirror cluster status` checks that.
- The CA key lives on the voting nodes, and on every full node while fewer than three nodes vote. The leader always
  holds it. A node receives the key from the leader inside the TLS of the cluster port when it gets a vote, and
  deletes its file when it loses the vote.
- Node certificates and server certificates start 1 hour before they are signed, as `internal/certs` dates every
  certificate back. That is far more than the 20 seconds two nodes may differ, so a node whose clock is behind still
  connects, and learns of its difference from `clock-skew` and not from a failed handshake.
- A node without the key gets its node certificate and its server certificate from the leader. The server key lives
  only in memory, so the node asks again at every start and before each renewal (`internal/certs`: 30 days, renewed
  after two thirds). The leader signs only for a member, only agreed names, and writes every certificate it signs to
  the audit log.
- `mirror cluster rotate-ca [<name>...]` creates a new CA on the leader: the CA certificate, the intermediate
  certificate, and the CA key, which is the key of the intermediate. It hands the key and the intermediate to the
  nodes that hold a key. The new CA may sign for `cluster.name`, the agreed names of every node, and the names given
  to the command, so a name outside the old constraints is agreed after `--finish`. `mirror config ca` then shows
  both CA certificates, and the operator gives clients the new one.
  `mirror cluster rotate-ca --finish` makes every node use server certificates from the new CA, ends the trust of the
  nodes in the old CA, and deletes the old key on every node. The removal of a node that held the CA key, and a
  recovery, raise `ca-rotation-needed` until the rotation is finished.
- `--finish` ends no trust on the clients. A client trusts the old CA certificate until its operator removes it, and
  whoever holds the old key can pose as mirror to that client until then. `--finish` therefore asks the operator to
  type `clients updated`, to confirm that every client has the new CA certificate and no longer the old one; a client
  without the new one refuses every node afterwards. `ca-rotation-needed` says this too.
- A recovery on a node without the CA key needs the CA files of the cluster in its `tls.ca_dir`. Without them it
  creates a new CA, and every client needs the new CA certificate. The prompt of the recovery says which case holds.
- The database key and the key of encrypted blobs belong to one node and never leave it
  ([decision 0026](../decisions/0026-encrypt-blobs-from-private-upstreams.md)). A secret inside a command, such as an
  upstream credential, travels inside the TLS of the cluster port, and each node stores it in its own encrypted
  database. `store` seals the field below the writes of agreed state, so the apply stays free of random numbers.

## What goes through the log

| State | Through the log | Note |
|---|---|---|
| Policy, package types, mirrors, upstream credentials, deny and allow entries, exemptions, releases, pins, private namespaces | yes | one order on every node, and a report when a change is in force on every node |
| Users, roles, tokens: create, rotate, revoke | yes | a revoked token must not work on a node that missed it |
| Session records: created at a login, ended by a sign-out or an admin | yes | a browser can reach another node on every connection |
| Hash records, publish times ([decision 0043](../decisions/0043-publish-time-pinned-at-first-sight.md)), recorded OCI tag digests | yes | the log decides which node saw a file or a version first; see below |
| Quarantine marks, alert acknowledgments | yes | one state for all admins |
| Members with their pinned public keys and agreed names, kinds of nodes, cluster version, join codes and approvals, holder of the failover address, `[cluster]` settings, `database.ignore_settings` | yes | the safety of the cluster depends on one value on every node |
| Audit log entry of a change to agreed state | written by the apply function on every node | from the actor and the time in the command, with the node id and sequence number of that node |
| Audit log entries of served files and other requests | no | written on the node before the first byte is sent ([decision 0027](../decisions/0027-audit-log-in-the-database.md)), then copied to every voting node ([decision 0057](../decisions/0057-audit-log-copied-to-the-voting-nodes.md)) |
| Last use of a session and of a token | no | node state, written per request; the nodes share it every minute ([decision 0061](../decisions/0061-logins-and-sessions-in-a-cluster.md)) |
| Failed-login counts | no | kept by the leader, which every login reaches; the 100th failure disables the password by a command ([decision 0061](../decisions/0061-logins-and-sessions-in-a-cluster.md)) |
| Blobs, the list of blobs, metadata cache, feed copy, state of the Go checksum database, index paths of APT mirrors, scrub progress, list of often requested files, metrics | no | node state; it can be rebuilt or belongs to one node |
| Address and port of the cluster listener | no | node state |

The rules of [agreed state and node state](06-architecture.md#agreed-state-and-node-state) hold: one apply function,
a command with every input that could differ between nodes, a deterministic apply, and no change that depends on a
timer of one node.

The first sight of a file or of a version is the only frequent write. The node that fetched it passes the hash record,
the publish time, or the sight of the version (`docs/concepts/04-policy-model.md`) to the leader as a command. For a
sight, the leader checks that the upstream metadata lists the version.

- When that node is not the leader, the leader fetches the upstream metadata of that version itself and appends the
  command only when it states the same hash and a publish time at most 1 hour from the proposed one. For a hash
  record of the source `first-download` ([decision 0042](../decisions/0042-go-checksum-database.md)) the leader
  downloads the file itself and computes the hash
  ([decision 0055](../decisions/0055-node-keys-joins-and-the-ca-key.md)).
- Two publish times up to 1 hour apart are agreed as the later one, which gives the longer cooldown. Two answers of
  one upstream can differ by that much while its replicas catch up.
- A different hash, or publish times more than 1 hour apart, refuses the command and raises `first-sight-mismatch`.
  The file is not served.
- The leader checks first and appends after, off the path of the commit: the log never waits for a fetch. It checks at
  most 10 proposals and 100 MiB of downloads per second from each node; a download is also bounded by
  `cache.max_artifact_size`. Further proposals wait at the node that made them, in a queue of at most 1000, and the
  pull waits with them. A proposal that finds the queue full, or is not checked within 10 seconds, ends the pull with
  503, `Retry-After: 10`, and the planned reason code `first-sight-busy`. A member that was taken over cannot make
  the leader fetch without limit, and an honest node with an empty cache waits instead of failing.
- The leader puts the records that arrive during one disk write into one entry. Applying the command stores the
  value, or keeps the stored one when another node was first.
- The node then compares: a different hash blocks with `hash-mismatch`. The file leaves the node only after the record
  is applied there. Later pulls of the same file need no command.
- Every voting node must reach every upstream: while a leader cannot reach one, the first sights of that mirror wait
  and fail with `upstream-unavailable`.

### Audit log entries of other nodes

[Decision 0057](../decisions/0057-audit-log-copied-to-the-voting-nodes.md):

- Each node sends its audit log entries to every voting node over the cluster port, in the order of its chain, on a
  connection of its own. A pull never waits for the copy.
- A voting node stores an entry only when its hash and the link to the entry before it match the chain of its node
  (the `node`, `seq`, and `prev_sha256` columns of the audit log). An entry that does not fit stops the copy of that
  node and raises `audit-copy-broken`.
- Entries of a node that are not on a majority of the voting nodes after 10 minutes raise `audit-copy-behind`.
- A node that gets a vote copies the entries it lacks from the leader before it counts as holding the copy.
- A node never deletes its own entries after the copy ([decision 0027](../decisions/0027-audit-log-in-the-database.md)).
- A search on a voting node reads its own table. A search on another node is answered by the leader over the cluster
  port. A change to agreed state is in the chain of every node; a search shows it once.

## The serving rule

[Decision 0037](../decisions/0037-a-node-serves-only-with-a-fresh-confirmation.md) is check 0 of the
[policy](04-policy-model.md#order-of-checks):

- A node answers a package request only while it holds a confirmation that is younger than the age it carries:
  `cluster.confirmation_age`, 5 seconds by default, at least 4 times `cluster.election_timeout` plus 1 second, and 30
  seconds at most ([decision 0058](../decisions/0058-bounds-of-the-serving-rule.md)). There is no value that turns the
  rule off.
- A confirmation names the commit index that the leader had when it received the question, and carries the value of
  `cluster.confirmation_age` in force at that index. The node serves with that age, not with the value it applied
  itself or the one in its file.
- The age is measured on the node's own clocks, from the moment it sent its question: the largest of three elapsed
  times. They are the monotonic clock of Go, the wall clock, and a clock that counts the time the machine was asleep:
  `CLOCK_BOOTTIME` on Linux ([`clock_gettime(2)`](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)),
  `CLOCK_MONOTONIC` on macOS, which continues while the system is asleep
  ([`clock_gettime(3)`](https://github.com/apple-oss-distributions/Libc/blob/main/gen/clock_gettime.3)), and
  `GetTickCount64` on Windows, which Microsoft names for elapsed time that includes sleep and hibernation
  ([interrupt time](https://learn.microsoft.com/en-us/windows/win32/sysinfo/interrupt-time)). Its steps of 10 to 16
  milliseconds are small against an age of seconds.
- A node drops an answer that arrives when its question is already as old as the age the answer carries. A late
  answer therefore shortens the time the node may serve and never lengthens it: whatever the delay, a node serves
  with a confirmation for at most the carried age after it sent the question, and the leader received that question
  before it answered.
- The leader confirms itself the same way: it exchanges messages with a majority after the question.
- A node asks with its answer to every heartbeat, so a node in contact with the leader renews its confirmation every
  heartbeat and never waits.

### What a client sees

| Situation | Package client | Load balancer and `/readyz` |
|---|---|---|
| Every node reaches the leader | answers as from a single node | 200 on every node |
| A new leader is elected | pulls continue: the confirmations of 5 s outlast an election. A write on the user port or the admin port gets 503 with the code `no-quorum` and `Retry-After: 2`. | 200 |
| One node is cut off | that node answers for at most the rest of its confirmation, then closes its repository and user listeners and its idle connections. A new connection is refused, and the client moves on. A request on an open connection gets 503 with `no-quorum`, `Retry-After: 1`, and `Connection: close`. | 503, then no answer: the node leaves the pool |
| No part of the cluster has a majority | every node stops when its confirmation runs out, 5 s on its own clock. No change can be made. | every node fails |
| A node drains | it finishes running transfers and takes no new ones | 503 first, see [drain](#drain) |

- A refused connection moves every tested client to the next address at once; a 503 moves none
  ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)). That is why the listeners
  close.
- A single node never closes its listeners for a policy reason. It confirms itself, and a block answers with a reason.
- The admin port stays open on a node that may not serve. It shows the reason, and its data is marked with the time of
  the last confirmation.
- A transfer that started before a block finishes. The decision was made at the check.

### When a change is in force on every node

The leader reports command i as in force on every node when each node that serves reported that it applied i, or when
1.25 times the wait age has passed on the leader's clock since i was committed
([decision 0058](../decisions/0058-bounds-of-the-serving-rule.md)). The wait age is the highest
`cluster.confirmation_age` in force at any index from the last one committed 37.5 seconds before the commit of i up to
i-1; 37.5 seconds is 1.25 times the largest age, 30 seconds.

- A confirmation without i names an index below i. It answers a question that the leader received before the commit,
  and it carries the age in force at that index, whether the leader sent it before the commit, sends it after the
  commit, or still has the question pending. The wait age covers all three, because it takes every index below i into
  account, not only the answers sent so far.
- A question that the leader received more than 37.5 seconds before the commit ends its serving time before the
  commit, so older indexes do not count. A lowered age therefore counts only once no confirmation with the old one can
  be in use.
- A leader elected less than 1.25 times 30 seconds ago assumes 30 seconds, the highest value allowed, because it does
  not know what its predecessor answered.
- The factor is fixed and covers clocks that run at rates up to 25% apart.

```text
12:00:00.000  an admin revokes the token ci-runner-1 on mirror-2
12:00:00.040  the leader mirror-1 stored it on 2 of 3 nodes: committed
12:00:00.050  mirror-1 and mirror-2 refuse the token
              mirror-3 is cut off; it sent its last question at 11:59:57.500 and got an index below the revocation
12:00:02.500  mirror-3's confirmation is 5 s old: it answers no package request
12:00:06.290  the leader reports the revocation in force on every node: 1.25 times 5 s after the commit
```

Until then the screens show `in force on 2 of 3 nodes, mirror-3 stops by 12:00:06.290 at the latest`.

A raised age at the same time, with the answer sent after the commit:

```text
12:00:00.000  index j commits: cluster.confirmation_age goes from 5 s to 30 s
12:00:00.010  the question of mirror-3 reaches the leader, whose commit index is j
12:00:00.040  index i, the revocation, commits
12:00:00.045  the leader answers the question: index j, age 30 s; then mirror-3 is cut off
12:00:30.010  mirror-3 stops at the latest: 30 s after it sent the question, which was before 12:00:00.010
12:00:37.540  the leader reports i in force on every node: the wait age is 30 s, the age at j, so 1.25 times 30 s
```

An age taken only from the answers sent before the commit would be 5 s and report i in force at 12:00:06.290, while
mirror-3 still serves without it.

### Clocks

- Every answer to a heartbeat carries the wall clock time of the node. The leader compares it with its own wall clock
  at the middle of the round trip and so knows the difference of each voting node to its own clock.
- With 3 or more voting nodes the reference is the median of the wall clocks of the voting nodes, the leader's
  included. While a majority of them has a correct clock, the median lies between correct clocks, so one wrong clock,
  the leader's included, cannot move it.
- The leader sends its wall clock time and its own difference to the reference in every confirmation. A node compares
  them with its own wall clock at the middle of the round trip.
- A difference to the reference above 1 second raises `clock-skew` as a warning. Above 10 seconds the node serves
  nothing, as without a confirmation, and raises it as critical. It serves again when the difference is below 1
  second.
- A leader more than 10 seconds from the reference hands its leadership to the voting node closest to it and stops
  serving. A node more than 10 seconds from the reference starts no election until it is within 1 second again.
- With fewer than 3 voting nodes no majority can check a clock, and the leader's clock is the reference. Each
  `clock-skew` alert in such a cluster says so and names the leader.
- The bound exists because every node decides with its own wall clock: the cooldown and the age of a publish time,
  the expiry of tokens, exemptions, and releases, the age and idle time of a session, the 15 minutes of a join code,
  and the validity of certificates. With 10 seconds at most, two nodes decide the same request at most 20 seconds
  apart, against cooldowns of days and expiries of hours or more. Every node needs a time service.

Limits of the rule:

- A virtual machine that the hypervisor pauses can miss the pause on every clock of the guest until its wall clock is
  corrected. It can answer from old state for up to one more confirmation age after it resumes; its next confirmation
  then shows the clock difference.
- Package requests are answered only while a majority of the voting nodes is reachable. Without one, nothing is
  served until the majority is back or a person runs the [recovery](#recovery-after-a-lost-majority).

## How clients reach the cluster

[Decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md): the operator's load balancer,
or the [failover address](#the-failover-address) on Linux. mirror has no load balancer and no DNS server.

- `/livez` (the process answers) and `/readyz` (this node may serve now) on the repository port and the user port,
  without a token and without content. `/livez` does not depend on the cluster: a supervisor that restarts a node
  because it lost the majority makes a split worse.
- `/readyz` fails while the start is not finished, without a fresh confirmation, during a drain, and while no audit
  log entry can be written.
- Writes on the user port and the admin port are passed to the leader over the cluster port. The leader checks the
  session or token again. The forwarding node adds the client address and its node id; the leader takes them only
  from a node with a valid node certificate. mirror never redirects a client to another node: clients drop their
  credentials on a redirect to another host.
- The client address comes from the [PROXY protocol](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt)
  only from the addresses in `<port>.proxy_protocol_from`, and from a forwarded header only from
  `<port>.trusted_proxies` in the TLS mode `"proxy"`. A PROXY header from any other address closes the connection.
- `mirror cluster lb-config [--json]` prints what a load balancer needs, in no product's format: each serving node
  with the addresses of its repository port and user port, the check (`GET /readyz` over TLS with the CA certificate
  of mirror, 200 means ready, every 2 seconds, 2 failures take the node out), `drain.notice`, and whether the ports
  expect the PROXY protocol.
- A session is valid on every node. A node ends a session for idle time by the newest last use it knows
  ([decision 0061](../decisions/0061-logins-and-sessions-in-a-cluster.md)): every 60 seconds each node asks the
  others how long ago they saw the last request of each session, and counts that age back from the moment it asked.
  A shared last use is never later than the true one, so no session outlives `auth.idle_timeout`.
- Every login reaches the leader, which counts the failed logins of
  [local accounts](05-roles-and-auth.md#local-accounts) and the break-glass admin for the whole cluster. A new leader
  starts the counts at zero; the 100th failure in a row disables the password by a command, and that stays.

## Leader change

- Elections follow the [Raft paper](https://raft.github.io/raft.pdf), section 5.2, with Pre-Vote and a leader that
  steps down when it hears from no majority for an election timeout (dissertation, sections 9.6 and 6.2,
  [ongardie/dissertation](https://github.com/ongardie/dissertation)). Both are always on and have no setting.
- A node ignores a vote request while it heard from a leader within the shortest election timeout, so a removed node
  cannot depose a working leader (dissertation, section 4.2.3). The vote requests and the Pre-Vote requests of a
  leadership transfer carry a flag that lifts this rule, as the same section says, so a transfer works while every
  node hears the leader.
- A new leader commits an empty command of its term before it answers a confirmation or changes the member list
  (dissertation, section 6.4, and
  [the author's correction of 2015](https://groups.google.com/g/raft-dev/c/t4xj6dJTP6E/m/d2D9LrWRza8J)).
- `cluster.heartbeat` is 100 ms and `cluster.election_timeout` is 1 s by default, agreed settings that are the same on
  every node. Each election timeout is drawn at random between the value and twice the value, so a new leader is in
  place within about 3 s, before the confirmations of 5 s run out. The round trip between voting nodes, with the
  sync of the log to disk, must stay far below the heartbeat; `link-slow` is raised above 50 ms.
- A planned change uses a leadership transfer (dissertation, section 3.10): the leader stops taking commands, brings
  the target up to date, and tells it to start an election. Drain, upgrade, and removal of the leader start with it.
- Leadership never moves back by itself. More than 3 changes of the leader in 1 hour raise `leader-unstable`.

## Drain

`mirror drain [--force]` takes this node out of service and stops it, on the host of the node. A stop by the service
manager runs the same steps without the question of step 3. The audit log entry is `node.drain`.

| Step | What happens |
|---|---|
| 1 | `/readyz` answers 503, and the cluster view shows the node as draining. |
| 2 | A leader hands its leadership to a follower that is up to date. |
| 3 | A voting node hands its vote to a standby, when one exists: the standby gets the vote first, then the node gives its vote up. Without a standby the node keeps its vote, and the command shows how many nodes the cluster can lose while it is down and asks for confirmation. |
| 4 | mirror waits `drain.notice`, the time a load balancer needs to notice. |
| 5 | The repository and user listeners close, then the idle connections ([`http.Server.Shutdown`](https://pkg.go.dev/net/http#Server.Shutdown)). |
| 6 | Running transfers finish, for at most `drain.timeout`. |
| 7 | The process exits. The next start serves again. |

- A vote does not move back by itself; after the next start the node gets a kind by the table after
  `cluster.promote_after`.
- A drain is refused when the stop would leave the voting nodes that are left and reachable without a majority,
  unless `--force` is given.
- On a single node the command asks first, because a drain there stops every client.
- The terminal UI has no key for it: the drain stops the process that the terminal UI talks to.
- An upgrade is a drain on one node at a time.

## Removing a node

- `mirror cluster remove <node>` on any node. The prompt names the node, its last contact, and how many nodes the
  cluster can lose afterwards, and asks for the node name to be typed.
- Refused when the voting nodes left and reachable would be no majority of the new set. Without a majority only the
  [recovery](#recovery-after-a-lost-majority) helps.
- To remove the leader, it first hands its leadership over; if that fails, the command fails.
- After the commit, every node refuses the node's pinned key, and the removed node gets no confirmation and stops
  serving. mirror then assigns the kinds again by the table, one change at a time.
- A healthy voting node is replaced by adding the new node first: it joins and catches up, then the old one is
  removed (dissertation, section 4.4).
- A dead voting node is removed before its replacement is added, because an added voting node raises the majority
  while the dead one still counts. A failed voting node that may come back loses only its vote, as
  [replacing a failed voting node](#replacing-a-failed-voting-node) says.

## Recovery after a lost majority

`mirror cluster recover` is for a majority that will not come back. It is a command of a person on the machine, with
no key in the terminal UI.

1. Turn the lost nodes off for good: power, network, and the failover helper. If they come back, they act as the old
   cluster.
2. Run `mirror cluster recover --plan` on each node that is left. It prints the term and the index of the last
   command each one holds, when it received it, and whether the node holds the CA key. The node with the highest term
   of its last command is the seed, and among equal terms the one with the highest index.
3. Run `mirror cluster recover` on the seed. The prompt names the nodes that will be declared lost, the time of the
   last change the seed received, and whether the CA stays or a new one is created, and asks for the names to be
   typed. The seed then takes every command it holds as committed, writes a member list with only itself, and starts
   a new cluster id.
4. The other nodes that are left join again with new join codes, as new nodes with an empty database.

The command writes an audit log entry and raises the alert `recovered`. It stays until an admin has reviewed the
changes the command lists.

What a recovery can cost:

| Risk | What it means |
|---|---|
| Lost changes | Commands that the lost nodes committed and the seed never received are gone: a block, a revoked token, a hash record. A report "in force on every node" from before the failure can be wrong. |
| Changes that were never committed | Commands that only the seed held become committed. |
| Two clusters | If the nodes declared lost are alive behind a split and are a majority, they keep serving as the old cluster with their own policy. The new cluster id keeps the two from mixing; only turning those nodes off stops them. |
| A new CA | A seed without the CA key and without the CA files of the cluster creates a new CA. Every client needs the new CA certificate. |

## Trust between nodes

The consensus tolerates nodes that crash, stop, restart, or lose messages. It does not tolerate a voting node that was
taken over: such a node can vote against the rules, and as leader it can roll back committed changes, append any
command, and sign certificates. Each voting node is protected like the CA key it holds.

What a member that was taken over can and cannot do while it is not the leader:

| It can | It cannot |
|---|---|
| serve wrong files and wrong answers to the clients that reach it | make another node serve a file: a first sight is checked by the leader against the upstream, and a copy by the receiver |
| write false audit log entries of its own, and stop sending them | change entries that the voting nodes already hold ([decision 0057](../decisions/0057-audit-log-copied-to-the-voting-nodes.md)) |
| forward writes with a client address of its choice | act as a user: the leader checks the session or token of every forwarded write and of every audit log search again |
| report false session ages and keep a session alive | keep a session past `auth.max_session_age`, which the session record holds |
| ask for a certificate | get one for a name that is not agreed, or pass as another member: the leader pins each member's public key |
| propose many first sights | make the leader fetch more than 10 times or 100 MiB a second for it, or hold up the log |
| report a wrong wall clock | move the [reference](#clocks) while a majority of the voting nodes has a correct clock |

After the removal of a node that held the CA key, the CA is rotated (`ca-rotation-needed`). Clients trust the old CA
certificate until their operators remove it.

## Upgrades with nodes on different releases

[Decision 0059](../decisions/0059-cluster-version-raised-by-a-person.md):

- The agreed state holds a cluster version, a number of its own. A release raises it by at most 1, and only when it
  adds a command kind, a command version, a message, or a format that the table below marks.
- A release runs with the cluster version it brings and with the one before it. A node whose release cannot run with
  the cluster version refuses to start or to join, and names the release it needs.
- The leader never appends a command of a kind or version above the cluster version. A node that meets a command it
  does not know stops applying it, and then stops serving by the serving rule.
- Applying a command of an older version gives the same result in the old and the new binary. A fix that changes the
  result is a new version of the command kind.
- A person raises the cluster version with `mirror cluster finish-upgrade` once every node, serve-only nodes included,
  runs a release that brings it. The command names the releases that can no longer join afterwards. Nodes on
  different releases for 24 hours, or a cluster version that is not raised 24 hours after the last node was upgraded,
  raise `version-skew`.

| Change in a release | Needs a raised cluster version |
|---|---|
| A new command kind or command version, a new message on the cluster port, a new format of the full copy | yes |
| A change to the serving rule or to the meaning of a `[cluster]` setting | yes |
| A new block or a stricter policy check that must hold on every node at once | yes; until the raise two nodes can decide the same request differently |
| A migration of the database of a node (issue #103) | no: each node migrates its own database after a backup ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)), and the agreed tables keep their digest |
| Web UIs, adapters, the terminal UI | no |

Order: serve-only nodes, standbys, followers one at a time, the leader last after a transfer. On each node:
`mirror drain`, install with `mirror update` (issue #105), start, migrate, catch up. The next node starts only
after the last one answers 200 on `/readyz`. `mirror cluster status` exits 0 only when every node is ready, so a
script can wait on it. Then `mirror cluster finish-upgrade`.

The way back of decision 0030, restoring the backup and starting the old binary, does not hold for a member of a
cluster: a restored database has forgotten votes and commands (dissertation, section 3.8). In a cluster the way back
is: remove the node, install the old release if it runs with the cluster version, and join again as a new node.
After `mirror cluster finish-upgrade` the old release no longer runs with the cluster.

## Copying often requested files between nodes

A file that clients ask for often is copied to the other nodes before a client asks there. Clients always come first,
and copies use spare capacity also while clients are served.

- One budget per node covers background work: copies to and from peers, and the scrub above the rate it needs to
  finish within `cache.scrub_interval` ([storage](09-storage-and-cache.md#scrub)), never above `cache.scrub_rate`. The
  scrub's floor is the one thing that load cannot push to zero.
- The budget is a number of parallel slots. Every 2 seconds mirror reads a client signal: the commit time of the
  audit log, the read rate of blobs for clients, and the delay of the Go scheduler, each against its own recent
  minimum, and whether a client request was refused by a limit. Good: one slot more. Bad: half the slots, and work
  above them pauses at the next 1 MB boundary. This is the increase and decrease of
  [RFC 5681](https://www.rfc-editor.org/rfc/rfc5681.html), section 3.1, with a delay signal as in
  [RFC 6817](https://www.rfc-editor.org/rfc/rfc6817.html), section 2.4.
- Hard limits are settings: `background.max_parallel`, `background.max_share`, `background.max_rate`. The adaptive
  part never goes above them.
- Every few minutes each node offers its peers a list of the files it served most, with its load and free slots, on
  the cluster port and not through the log. A lost list costs nothing.
- The receiver pulls. It asks the least busy peer that holds the file. A peer without a free slot answers `busy`, and
  the receiver tries the next one and waits longer each time. A copy that stops continues at its offset elsewhere.
- Copies run on their own connections on the cluster port, never on the connection of the log.

Rules that no setting turns off:

- A copy is written to a temporary file and checked against the hash record like a download from the upstream. No
  hash record, no copy.
- A node serves a copied file only after it checked it against upstream metadata that it fetched itself, as for a
  file it downloaded. A peer that was taken over cannot place a file that the upstream does not name.
- A node copies a file only if its own policy would serve it now. The sender checks the same, never reads from
  `quarantine/`, and never sends a blocked file. A node without a fresh confirmation neither sends nor copies.
- A file of an upstream with credentials is decrypted by the sender and encrypted with the receiver's own key.
- Copies count for `cache.max_size` and use at most `cluster.copy_share` of it. A copy never evicts a file that was
  served on this node, and a cleanup run removes copies that were never served first. Pinned files are copied first
  and outside the share.

## The failover address

For sites without a load balancer
([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)). Off by default, Linux only,
and useful from three voting nodes on. With a load balancer it stays off. In clouds that filter address
announcements it does not work, and the provider's load balancer is the way.

- `cluster.failover_address` names the address. The holder is agreed state, and only the leader changes it.
- A node holds the address only while it is the holder and its confirmation is fresh. After every confirmation it
  renews the address with a lifetime of 3 seconds minus the time since it sent the question of that confirmation
  (`valid_lft` in
  [`ip-address(8)`](https://man7.org/linux/man-pages/man8/ip-address.8.html)), so the system removes it when mirror
  stops or hangs.
- The leader names a new holder only among nodes that may serve, and only after the old holder released the address
  or could no longer hold it: 1.25 times 3 seconds plus 2 seconds since its last question.
- The new holder announces the address 3 times, 100 ms apart, and again every 3 seconds
  ([RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.html), section 3;
  [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.html), section 7.2.6, with the override flag).
- The address does not move back by itself. Every move resets the connections that are open on it.
- The two rights it needs, `CAP_NET_ADMIN` and `CAP_NET_RAW`
  ([capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html)), belong to a helper process with its
  own service unit, never to the server. The helper is the same binary, reads the address and the interface from a
  file that only root can change, and knows two requests on a local socket: hold and release. It checks the user of
  the caller. A server that was taken over can hold or release that one address, and nothing else.
- `mirror failover-address enable <address>` writes that file and enables the helper unit. It runs as root, once per
  node.
- Every node that does not hold the address connects to it now and then. An answer from another node than the holder,
  or no answer, raises `failover-address-conflict`.

## Alerts

Every row reaches the operator through the status endpoint, the metrics port, the admin web UI, the terminal UI, and
`mirror cluster status`; mirror sends no alert itself
([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)). The kinds, severities, and
metrics of all alerts are in [alerts and metrics](12-alerts-and-metrics.md#cluster); this page owns the conditions of
these rows. None of them is raised
on a single node, except `cluster-port-open` and `recovered`.

An alert of an event, marked "a person acknowledges it", may record an attack. It stays active until a security admin
or an admin acknowledges it with a note in the admin web UI, or the operator does with `mirror alert ack <id>` on the
local socket. No token can acknowledge it, and nobody acknowledges the alert of their own action.

| Kind | Raised when | Clears when |
|---|---|---|
| `cluster-port-open` | an operator opened the cluster port; the audit log entry is `cluster.port-open` | a person acknowledges it |
| `no-quorum` | this node held no fresh confirmation for 1 minute and answers no package request | it held a confirmation for 1 minute |
| `cluster-no-spare` | the cluster can lose 0 nodes while it has more than one node: a voting node is down, or there are two full nodes | the cluster can lose 1 node; for two full nodes it shows as a note |
| `cluster-even` | an even number of voting nodes for 10 minutes: a change is stuck between its two steps | the number is odd again |
| `node-unreachable` | a member had no contact with the leader for 5 minutes; after 24 hours it is raised again as urgent | contact for 5 minutes, or a person removed the node |
| `node-behind` | a node that joined or returned has not caught up for 10 minutes | it caught up |
| `version-skew` | nodes ran different releases for 24 hours, the cluster version was not raised 24 hours after every node could run it, or a node is too old or too new to join | one release on every node, and the cluster version raised |
| `leader-unstable` | more than 3 changes of the leader in 1 hour | one hour without a change |
| `link-slow` | the median of the round trip and the disk sync of the log between the leader and a voting node over 5 minutes is above 50 ms | below 40 ms for 10 minutes |
| `clock-skew` | the wall clock of a node differs from the [reference](#clocks) by more than 1 second; critical above 10 seconds, where the node stops serving. With fewer than 3 voting nodes the alert says that the leader's clock is the reference and no majority can check it. | below 1 second for 10 minutes |
| `first-sight-mismatch` | the upstream metadata that the leader fetched states another hash than a node proposed, or a publish time more than 1 hour from it | a person acknowledges it |
| `ca-rotation-needed` | a node that held the CA key was removed, or a recovery ran; critical. The alert says that clients trust the old CA certificate until their operators remove it. | `mirror cluster rotate-ca --finish` ran |
| `config-differs` | the agreed settings in the config file of a node differ from the agreed state | the file and the state agree |
| `audit-copy-behind` | audit log entries of a node are not on a majority of the voting nodes after 10 minutes | they are |
| `audit-copy-broken` | a voting node received an audit log entry that does not fit the chain of its node | a person acknowledges it |
| `failover-address-conflict` | another host answers for the failover address, or the holder does not answer | a person acknowledges it, after no other host answered for 10 minutes; it never clears by itself |
| `recovered` | a recovery ran | a person acknowledges it after reviewing the changes the recovery lists |

## Commands

Every command reaches the running mirror through the local socket
([decision 0034](../decisions/0034-local-socket-for-commands.md)) and writes an audit log entry when it changes
something; the kinds of these entries start with `cluster.`, and a drain writes `node.drain`. The exit codes are
those of [configuration](07-configuration.md#commands); code 4 says that the state needs a person, and code 5 that
mirror is not running (issue #111). Every
action of the terminal UI is also a command ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)).

| Command | Does | Refused when |
|---|---|---|
| `mirror cluster status [--detail] [--json]` | Nodes with kind, state, release, last contact, and how far behind; how many nodes the cluster can lose; a waiting join with the name and kind it asked for, never its fingerprint; open alerts. `--detail` adds terms, voting, and the confirmation of each node. Exit 0 when every node is ready, 4 when a node is not ready or a cluster alert is open, 5 when mirror is not running. | |
| `mirror cluster port open <address> [--port <n>]` | Opens the cluster port without a restart. | the address is not on the host, or the port is in use |
| `mirror cluster port close` | Closes it. | the node has other nodes in its cluster |
| `mirror cluster add [--serve-only] [--output <file>]` | Writes a join code, once, to a new file with mode 0600 or to stdout. | the cluster port is closed, the file exists, or the node has no fresh confirmation |
| `mirror cluster join <address> --code-file <file>` | Joins the cluster at the address: prints the fingerprint of its node key and waits for the approval. | the node holds agreed state of its own, the file can be read by others, or the code is used or expired |
| `mirror cluster approve <fingerprint>` | Approves the waiting join whose node key has the typed fingerprint, read off the new machine, and shows the names the node asked for. Takes only the whole fingerprint. | no join waits with that fingerprint, or it waits longer than 15 minutes |
| `mirror cluster names <node> <name>...` | Sets the agreed names of a node, for its server certificate. | a name is not a host name or an IP address, or the CA may not sign for it |
| `mirror cluster rotate-ca [--finish] [<name>...]` | Creates a new CA for `cluster.name`, the agreed names, and the names given; `--finish` moves every node to it, ends the nodes' trust in the old CA, and deletes the old key, after the operator types `clients updated`. | `--finish` before the new CA exists |
| `mirror cluster replace <node>` | Gives the vote of a failed voting node to a standby, after a typed confirmation. | see [replacing a failed voting node](#replacing-a-failed-voting-node) |
| `mirror cluster remove <node>` | Removes a node for good, after a typed confirmation. | the voting nodes left and reachable would be no majority |
| `mirror cluster finish-upgrade` | Raises the cluster version, after confirmation. | a node runs a release that cannot run with the new version |
| `mirror cluster recover [--plan]` | The [recovery](#recovery-after-a-lost-majority); `--plan` only prints what the node holds. | the node is part of a majority |
| `mirror cluster lb-config [--json]` | Prints what a load balancer needs for the cluster. | |
| `mirror drain [--force]` | The [drain](#drain) of this node; the process stops at the end. | the stop would leave the voting nodes without a majority, without `--force` |
| `mirror failover-address enable <address>`, `disable` | Writes the file of the helper and enables or disables its unit. As root. | not Linux; the address is not in the subnet of an interface |

## Settings

Agreed settings live in `[cluster]` and go through the log; start settings of the node live only in the file of that
node ([configuration](07-configuration.md#where-a-setting-lives)). The reference gets these keys when cluster mode is
built, and the duration type gets the units `s` and `ms` with them.

| Key | Kind | Default | Allowed values |
|---|---|---|---|
| `cluster.name` | agreed | not set | the host name clients use for the cluster: the load balancer, the failover address, or a DNS name. It goes into the server certificate of every node. |
| `cluster.confirmation_age` | agreed | `"5s"` | from 4 times `cluster.election_timeout` plus 1 s to `"30s"`; no value turns the rule off |
| `cluster.max_voters` | agreed | `5` | `5` or `7` |
| `cluster.promote_after` | agreed | `"30s"` | `"10s"` to `"10m"` |
| `cluster.heartbeat` | agreed | `"100ms"` | `"20ms"` to `"1s"` |
| `cluster.election_timeout` | agreed | `"1s"` | `"500ms"` to `"7s"`, and at least 5 times `cluster.heartbeat` |
| `cluster.copy` | agreed | `true` | `false` turns copying between nodes off; the scrub keeps its budget |
| `cluster.copy_share` | agreed | `"10%"` | `"0%"` to `"50%"` of `cache.max_size` |
| `cluster.failover_address` | agreed | not set | an IP address; Linux nodes only |
| `drain.notice` | node | `"0"`; `"10s"` when a port of the node sets `proxy_protocol_from` or `trusted_proxies` | `"0"` to `"5m"` |
| `drain.timeout` | node | `"60s"` | `"0"` to `"1h"` |
| `background.max_parallel` | node | `4` | `1` to `64` |
| `background.max_share` | node | `"40%"` | `"1%"` to `"90%"` of the highest transfer rate the node measured |
| `background.max_rate` | node | not set | a size per second |
| `<port>.proxy_protocol_from` | node | empty | IP addresses or prefixes of load balancers that pass TLS through; `repository` and `user` only |

- The longest election timeout is twice the value. A confirmation outlasts two of them, one to notice a failed leader
  and one for an election that fails once, plus 1 second for messages and disk sync.
- `cluster.confirmation_age` and `cluster.election_timeout` are checked together, with the values that would be in
  force after the change. `mirror config check` reports a file that breaks the bound, a start with it stops, and a
  reload with it changes nothing. The admin API refuses a change of one of the two that breaks the bound with the
  other; a change of both in one request is checked with both new values.
- `tls.names` of a member is compared with its agreed names, not proposed.

The cluster port has no key ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)). The values that
`docs/concepts/03-security-defaults.md` lists, the confirmation age and the failover address, change only by its rules.

### Agreed settings in the file of each node

[Decision 0056](../decisions/0056-agreed-settings-from-the-files-of-several-nodes.md):

- `mirror config reload` on a node proposes the agreed settings of its file to the leader as one command, with the
  node as the source. They are in force on every node once applied, and marked as set by a file.
- A start never proposes them on a node that has other members. A single node proposes them at its start, as
  [configuration](07-configuration.md#where-a-setting-lives) says.
- A reload that would change a value that the file of another node set names that node and asks for confirmation.
- A node whose file sets agreed settings that differ from the agreed state raises `config-differs`. A file that sets
  no agreed setting is not compared.
- `database.ignore_settings` is an agreed setting in a cluster: every node ignores the same database settings.

## Rules for the design of a single node

These rules hold from the first version, so that cluster mode needs no rebuild.

Already in the code:

- Agreed state and node state are in separate tables, and each table of the migrations says which kind it holds
  (`internal/store/migrations`).
- Every audit log entry carries the node id, a sequence number of that node without gaps, and the hash of the entry
  before it of the same node (migration 0002, `internal/audit`).
- The node id is 128 random bits, created at the first start (`cmd/mirror`).
- Writes of agreed state take every time and actor from the caller, and a secret field is sealed in `store` below
  them (`store.WriteAgreed`).
- Check 0 of the [policy](04-policy-model.md#order-of-checks) runs on every request; a single node confirms itself.
- The cluster port, 10477, cannot be given to another listener (`internal/config`), and the audit log has the kinds
  `cluster.port-open` and `cluster.port-close`.
- Only the serving process writes the database ([decision 0034](../decisions/0034-local-socket-for-commands.md)).

Still to build before cluster mode:

| Rule | Why | Document |
|---|---|---|
| Every change to agreed state is a command, applied in order by one apply function, with the applied index in the same transaction | a node applies each command once, and two nodes that apply the same commands hold the same state | [architecture](06-architecture.md#agreed-state-and-node-state) |
| Nothing that decides a request is cached without the applied index it was built from | a compiled policy or a filtered version list from before a block is not used after it | 06 and 09 |
| A restored database never rejoins under its old node id | a restored node has forgotten its votes and commands | the downgrade steps of issue #103 |
| The agreed tables have a digest, computed in a fixed order over plain values | nodes that differ are found, and a full copy is checked | 06 |
| Every setting is marked agreed or node; a setting that the nodes must share is agreed | a node with its own value would break the serving rule | 07 and the reference: `[cluster]`, `[drain]`, `[background]` |
| The reason code `first-sight-busy`, 503, joins the code table of the policy model together with its status in `internal/codes_test.go` | the test refuses a code in the table that the code does not know | [policy model](04-policy-model.md#reason-codes) |

## Tests before code

The simulation and the model check exist before the first line of the cluster code
([decision 0033](../decisions/0033-cluster-with-a-quorum-and-own-consensus-code.md)). The algorithm takes time and
messages as input and reads no clock, so a gate can forbid `time.Now` in it as in `command`.

| Test | What it finds |
|---|---|
| Simulation: every node in one process and one thread, a network, a clock per node, and a disk under the control of the test, all driven by one seed | election, replication, and membership errors, with a seed that replays the failure (dissertation, section 8.3) |
| Crashes between any two writes, and a write that is lost because it was not synced | an apply without its applied index, a lost vote, a member that rejoins with forgotten state |
| Messages lost, repeated, delayed, and reordered | a command applied twice or never |
| Split networks, also one-way and partial | two leaders, a leader that cannot be deposed, a cut-off node that keeps serving |
| Clocks at different rates, a clock that stops, a wall clock that is wrong on one voting node or on the leader, and answers delayed past their age | that the window of the serving rule holds within its assumptions, and how far it grows when they break; that one wrong clock never moves the reference |
| History check over every run | a hash record never has two values; after "in force on every node" for command i, no node decides with a state before i; at most one leader per term; a committed command is never lost; nodes at the same index have the same digest |
| Model check with TLC ([decision 0060](../decisions/0060-model-check-with-tla-tools.md)): the [published specification](https://github.com/ongardie/raft.tla), extended by Pre-Vote, the step-down of the leader, the leadership transfer, the change of a vote in two steps, and the serving rule with clocks up to 25% apart | errors in the design before code; the serving rule has no published specification |
| Fuzzing of the message decoder, the log reader, and the reader of the full copy | panics and broken rules on hostile input from a peer |
| Real processes on one host, a proxy that drops and delays, and hard kills | the parts the simulation replaces: SQLite, sync to disk, TLS |
| A recorded log replayed by two releases | an apply that gives another result after an upgrade |
| The copy controller as a function of state, signal, and time | the hard limits are never passed; one bad interval halves the slots; a blocked or quarantined file is never copied under any order of events |
| A member that was taken over: false first sights, a flood of first sights, false session ages, certificate requests for names that are not agreed, a certificate that the CA signed for a key that is not pinned, a second key with a used join code | each is refused or bounded as [trust between nodes](#trust-between-nodes) says |
| The audit log copy with entries lost, repeated, reordered, and changed | an entry stored out of order or with a broken chain; a node whose entries never reach a majority without an alert |
