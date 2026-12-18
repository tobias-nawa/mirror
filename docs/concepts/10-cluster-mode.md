# Cluster mode

How several nodes of mirror agree on one state, when a node may answer a package request, how nodes join and leave,
and what an operator sees and types. This is the planned design; the binary only prints its version today. The terms
are those of `docs/concepts/01-overview.md` and the [terms below](#terms).

```sh
# on a node of the cluster, as an operator of the host
mirror cluster port open 192.0.2.11      # open the cluster port, 10477, on this address
mirror cluster add > join.code           # print a join code once; it works for 15 minutes
# on the new machine: mirror serve runs with an empty database; join.code has mode 0600
mirror cluster join 192.0.2.11:10477 --token-file join.code
mirror cluster status                    # nodes, kinds, versions, and how many nodes the cluster can lose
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
| join code | A one-time secret that lets one new machine join. A person issues it; it works for 15 minutes. |
| cluster port | Port 10477, between nodes only. Closed until an operator opens it ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)). |
| drain | Taking a node out of service before a stop: not ready first, then listeners closed, then running transfers finished. |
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
  between the two steps of one change, and such a change starts only when every node in it is healthy.
- With two full nodes, a failure of the first node stops package requests on both until it is back. The join command
  prints this after the second join. A third full node removes the limit.
- mirror gives the votes to the full nodes that were healthy longest. `mirror cluster maintenance` moves a vote.

| Step | Who |
|---|---|
| A new node catches up: a full copy of the agreed state at one index, then the log after it | mirror |
| A full node gets a vote: caught up, healthy for `cluster.promote_after` (30 s), on a version the cluster accepts, and the table asks for one more voting node. One change at a time. | mirror |
| A node hands its vote and its leadership over before planned maintenance. Both nodes are up; a failed step changes nothing. | mirror, started by `mirror cluster maintenance` |
| Issue a join code | a person |
| Remove a node | a person |
| Lower the number of voting nodes. It follows only from a removal or from `cluster.max_voters`. | a person |
| Recover when the majority is lost for good | a person, on the machine |
| Replace a failed voting node by a standby | [open decision](#open-decisions) |

No timer removes a node or lowers the number of voting nodes. A wrong automatic step can stop package requests. It
cannot make a node serve old state, because the [serving rule](#the-serving-rule) holds on every kind of node.

## Joining

| Step | Where | What happens |
|---|---|---|
| 1 | a node of the cluster | `mirror cluster port open <address> [--port <n>]` opens the cluster port, 10477 by default, without a restart. The change is written to the audit log and raises the alert `cluster-port-open`. Address and port are node state and stay open across restarts. |
| 2 | a node of the cluster | `mirror cluster add [--serve-only]` prints a join code once. It holds the cluster id, the cluster port addresses of the voting nodes, the SHA-256 fingerprint of the CA certificate, and a random secret of 32 bytes. The hash of the secret, the kind of node, and the time it was issued go through the log. |
| 3 | the new machine | A fresh installation: `mirror serve` runs with an empty database, no user, no token, no mirror. A node with agreed state of its own refuses to join, because the join replaces that state. |
| 4 | the new machine | `mirror cluster join <address> --token-file <file>` reads the code from a file that group and others cannot read; a flag would show it in the process list and the shell history. The node accepts the connection only when the CA certificate behind the address has the fingerprint from the code. |
| 5 | the leader | The node at the address passes the code and a certificate request of the new node to the leader. The leader checks that the code is unused and less than 15 minutes old and appends one command: the code is used, and a node with a new random id joins with the kind of the code. After the commit it signs the node certificate. |
| 6 | the new node | It receives the full copy, then the log. It opens its repository and user listeners only when it holds a fresh confirmation and its server certificate, so it never serves a half-loaded state. |
| 7 | mirror | After `cluster.promote_after` the new node gets its kind by the table above. |

- A join code works once. The log decides that, also when two nodes see the same code at the same moment. 15 minutes
  is fixed; an unused code needs no cleanup, because its age is evaluated when it is read.
- A used or expired code is refused with that reason. Every attempt is in the audit log.
- A node id is random and never used twice. A machine that was removed, lost its disk, or was restored from a backup
  joins again as a new node with a new code ([architecture](06-architecture.md#agreed-state-and-node-state)).

### Certificates and keys

- One CA for the whole cluster: the CA of the first node ([decision 0019](../decisions/0019-tls-on-by-default.md)).
  Clients trust one CA certificate for every node.
- Every connection on the cluster port is mutual TLS 1.3. Both sides show a node certificate from the CA of mirror
  that names the node id and the cluster id. A side accepts the other only when that node id is a member in its own
  copy of the agreed state. Every node that applied a removal refuses the certificate of the removed node.
- The server certificate of every node carries the names of its `tls.names` and `cluster.name`, so a client that
  reaches any node through the load balancer or the failover address sees a valid name. A port with the operator's
  certificate (`<port>.tls = "certificate"`) needs `cluster.name` in it; `mirror cluster status` checks that.
- The CA key lives on the voting nodes, at most five machines by default
  ([decision 0036](../decisions/0036-mirror-assigns-the-kinds-of-nodes.md)). A node receives it from the leader
  inside the TLS of the cluster port when it gets a vote, and deletes its file when it hands the vote on. A node
  without the key gets its certificates from the leader. Whether a standby holds the key is an
  [open decision](#open-decisions).
- The database key and the key of encrypted blobs belong to one node and never leave it
  ([decision 0026](../decisions/0026-encrypt-blobs-from-private-upstreams.md)). A secret inside a command, such as an
  upstream credential, travels inside the TLS of the cluster port, and each node stores it in its own encrypted
  database. `store` encrypts the field below the apply function, so the apply stays free of random numbers.

## What goes through the log

| State | Through the log | Note |
|---|---|---|
| Policy, package types, mirrors, upstream credentials, deny and allow entries, exemptions, releases, pins, private namespaces | yes | one order on every node, and a report when a change is in force on every node |
| Users, roles, tokens: create, rotate, revoke | yes | a revoked token must not work on a node that missed it |
| Session records: created at a login, ended by a sign-out or an admin | yes | a browser can reach another node on every connection |
| Hash records, recorded OCI tag digests | yes | the log decides which node saw a file first; see below |
| Quarantine marks, alert acknowledgments | yes | one state for all admins |
| Members, kinds of nodes, cluster version, join codes, holder of the failover address, `[cluster]` settings | yes | the safety of the cluster depends on one value on every node |
| Audit log entry of a change to agreed state | written by the apply function on every node | from the actor and the time in the command, with the node id and sequence number of that node |
| Audit log entries of served files and other requests | no | written on the node before the first byte is sent ([decision 0027](../decisions/0027-audit-log-in-the-database.md)); how they reach the other nodes is an [open decision](#open-decisions) |
| Last use of a token, idle time of a session, failed-login counters, metrics | no | node state, written per request |
| Blobs, the list of blobs, metadata cache, feed copy, scrub progress, list of often requested files | no | node state; it can be rebuilt or belongs to one node |
| Address and port of the cluster listener | no | node state |

The rules of [agreed state and node state](06-architecture.md#agreed-state-and-node-state) hold: one apply function,
a command with every input that could differ between nodes, a deterministic apply, and no change that depends on a
timer of one node.

The first sight of a file is the only frequent write. The node that fetched it passes the hash record to the leader
as a command. The leader puts the records that arrive during one disk write into one entry. Applying the command
stores the hash, or keeps the stored one when another node was first. The node then compares: a different hash blocks
with `hash-mismatch`. The file leaves the node only after the record is applied there. Later pulls of the same file
need no command.

## The serving rule

[Decision 0037](../decisions/0037-a-node-serves-only-with-a-fresh-confirmation.md) is check 0 of the
[policy](04-policy-model.md#order-of-checks):

- A node answers a package request only while it holds a confirmation that is at most `cluster.confirmation_age` old,
  5 seconds by default.
- The age is measured on the node's own monotonic clock, from the moment it sent its question. Clocks of nodes need
  not be set alike.
- The leader confirms itself the same way: it exchanges messages with a majority after the question.
- A node asks again well before its confirmation runs out, so a node in contact with the leader never waits.
- With `cluster.confirmation_age = "0"` a node asks for every batch of requests. Requests that arrive while a question
  is open share the next answer.
- The value is agreed state, and the leader sends it in every confirmation. A node never takes it from its own file.

### What a client sees

| Situation | Package client | Load balancer and `/readyz` |
|---|---|---|
| Every node reaches the leader | answers as from a single node | 200 on every node |
| A new leader is elected | pulls continue: the confirmations of 5 s outlast an election. A write on the user port or the admin port gets 503, `Retry-After: 2`, and the code `no-leader`. | 200 |
| One node is cut off | that node answers for at most the rest of its confirmation, then closes its repository and user listeners and its idle connections. A new connection is refused, and the client moves on. A request on an open connection gets 503 with `no-quorum`, `Retry-After: 1`, and `Connection: close`. | 503, then no answer: the node leaves the pool |
| No part of the cluster has a majority | every node stops when its confirmation runs out, 5 s on its own clock. No change can be made. | every node fails |
| A node drains | it finishes running transfers and takes no new ones | 503 first, see [drain](#maintenance-and-drain) |

- A refused connection moves every tested client to the next address at once; a 503 moves none
  ([decision 0040](../decisions/0040-clients-reach-a-cluster-through-a-load-balancer.md)). That is why the listeners
  close.
- A single node never closes its listeners for a policy reason. It confirms itself, and a block answers with a reason.
- The admin port stays open on a node that may not serve. It shows the reason, and its data is marked with the time of
  the last confirmation.
- A transfer that started before a block finishes. The decision was made at the check.

### When a change is in force on every node

The leader reports command i as in force on every node when, for each node that serves, the node reported that it
applied i, or 1.25 times the confirmation age has passed on the leader's clock since the leader received the last
question of that node that it answered with an index below i. The factor covers clocks that run at rates up to 25%
apart. A leader elected less than that time ago counts from its election for every node, because it does not know
what its predecessor answered.

```text
12:00:00.000  an admin revokes the token ci-runner-1 on mirror-2
12:00:00.040  the leader mirror-1 stored it on 2 of 3 nodes: committed
12:00:00.050  mirror-1 and mirror-2 refuse the token
              mirror-3 is cut off; it sent its last question at 11:59:57.500 and got an index below the revocation
12:00:02.500  mirror-3's confirmation is 5 s old: it answers no package request
12:00:03.750  the leader reports the revocation in force on every node
```

Until then the screens show `in force on 2 of 3 nodes, mirror-3 stops by 12:00:03.750 at the latest`.

Limits of the rule:

- A machine that is paused and resumed, such as a virtual machine or a suspended host, does not count the pause on
  its monotonic clock ([Go `time`](https://pkg.go.dev/time#hdr-Monotonic_Clocks),
  [`clock_gettime(2)`](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)). It can answer from old state for
  up to one more confirmation age after it resumes. With the value 0 this case does not exist.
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
  `<port>.trusted_proxies`.
- `mirror cluster lb-config` prints a load balancer configuration: the nodes as backends, the check on `/readyz`
  with the CA certificate of mirror, and the PROXY protocol.
- A session is valid on every node. A node ends a session for idle time by the newest last use it knows; how nodes
  share last uses is an [open decision](#open-decisions).

## Leader change

- Elections follow the [Raft paper](https://raft.github.io/raft.pdf), section 5.2, with Pre-Vote and a leader that
  steps down when it hears from no majority for an election timeout (dissertation, sections 9.6 and 6.2,
  [ongardie/dissertation](https://github.com/ongardie/dissertation)). Both are always on and have no setting.
- A node ignores a vote request while it heard from a leader within the shortest election timeout, so a removed node
  cannot depose a working leader (dissertation, section 4.2.3).
- A new leader commits an empty command of its term before it answers a confirmation or changes the member list
  (dissertation, section 6.4, and
  [the author's correction of 2015](https://groups.google.com/g/raft-dev/c/t4xj6dJTP6E/m/d2D9LrWRza8J)).
- `cluster.heartbeat` and `cluster.election_timeout` are agreed settings, the same on every node. Their defaults are
  an [open decision](#open-decisions). Each election timeout is drawn at random between the value and twice the value.
- A planned change uses a leadership transfer (dissertation, section 3.10): the leader stops taking commands, brings
  the target up to date, and tells it to start an election. Maintenance, drain, upgrade, and removal of the leader
  start with it.
- Leadership never moves back by itself. More than 3 changes of the leader in 1 hour raise `leader-unstable`.

## Maintenance and drain

`mirror cluster maintenance <node>` prepares a node for a stop:

1. A leader hands its leadership to a follower that is up to date.
2. A voting node hands its vote to a standby, when one exists: the standby gets the vote first, then the node gives
   its vote up. Without a standby the node keeps its vote, and the command shows how many nodes the cluster can lose
   while it is down and asks for confirmation.
3. The command prints `safe to stop`. `mirror cluster maintenance <node> --end` returns the node to the pool, where it
   gets a kind by the table. A vote does not move back by itself.

`mirror drain` takes the node out of service. The same steps run when the service manager stops mirror:

| Step | What happens |
|---|---|
| 1 | `/readyz` answers 503, and the cluster view shows the node as draining. |
| 2 | mirror waits `drain.notice`, the time a load balancer needs to notice. |
| 3 | A leader hands its leadership over. |
| 4 | The repository and user listeners close, then the idle connections ([`http.Server.Shutdown`](https://pkg.go.dev/net/http#Server.Shutdown)). |
| 5 | Running transfers finish, for at most `drain.timeout`. |
| 6 | The process exits. |

A drain is refused when the voting nodes left and reachable would be no majority, unless `--force` is given. An
upgrade is a drain on one node at a time.

## Removing a node

- `mirror cluster remove <node>` on any node. The prompt names the node, its last contact, and how many nodes the
  cluster can lose afterwards, and asks for the node name to be typed.
- Refused when the voting nodes left and reachable would be no majority of the new set. Without a majority only the
  [recovery](#recovery-after-a-lost-majority) helps.
- To remove the leader, it first hands its leadership over; if that fails, the command fails.
- After the commit, every node refuses the node's certificate, and the removed node gets no confirmation and stops
  serving. mirror then assigns the kinds again by the table, one change at a time.
- A dead voting node is removed before its replacement is added, because an added voting node raises the majority
  while the dead one still counts. A healthy one is replaced the other way round: the new node joins and catches up
  first (dissertation, section 4.4).

## Recovery after a lost majority

`mirror cluster recover` is for a majority that will not come back. It is a command of a person on the machine, with
no key in the terminal UI.

1. Turn the lost nodes off for good: power, network, and the failover helper. If they come back, they act as the old
   cluster.
2. Run `mirror cluster recover --plan` on each node that is left. It prints the last command each one holds and when
   it received it. The node with the newest one is the seed.
3. Run `mirror cluster recover` on the seed. The prompt names the nodes that will be declared lost and
   the time of the last change the seed received, and asks for their names to be typed. The seed then takes every
   command it holds as committed, writes a member list with only itself, and starts a new cluster id.
4. The other nodes that are left join again with new join codes, as new nodes with an empty database.

The command writes an audit log entry and raises the alert `recovered`. It stays until an admin has reviewed the
changes the command lists.

What a recovery can cost:

| Risk | What it means |
|---|---|
| Lost changes | Commands that the lost nodes committed and the seed never received are gone: a block, a revoked token, a hash record. A report "in force on every node" from before the failure can be wrong. |
| Changes that were never committed | Commands that only the seed held become committed. |
| Two clusters | If the nodes declared lost are alive behind a split and are a majority, they keep serving as the old cluster with their own policy. The new cluster id keeps the two from mixing; only turning those nodes off stops them. |

## Upgrades with nodes on different versions

- The agreed state holds a cluster version. The leader never appends a command of a kind or version above it. A node
  that meets a command it does not know stops applying it, and then stops serving by the serving rule.
- A node whose version cannot run with the cluster version refuses to start or to join, and says which version it
  needs. Which versions run together is an [open decision](#open-decisions).
- Applying a command of an older version gives the same result in the old and the new binary. A fix that changes the
  result is a new version of the command kind.
- The cluster version rises by a command, only when every node, serve-only nodes included, runs the new version. Who
  starts it is an [open decision](#open-decisions). Nodes on different versions for more than 24 hours raise
  `version-skew`.

| Change in a release | Needs every node on the new version first |
|---|---|
| A new command kind or command version, a new message on the cluster port, a new format of the full copy | yes: it waits for the cluster version |
| A change to the serving rule or to the meaning of a `[cluster]` setting | yes |
| A new block or a stricter policy check that must hold on every node at once | yes; during the upgrade two nodes can decide the same request differently |
| A migration of the database of a node (issue #103) | no: each node migrates its own database after a backup ([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)), and the agreed tables keep their digest |
| Web UIs, adapters, the terminal UI | no |

Order: serve-only nodes, standbys, followers one at a time, the leader last after a transfer. On each node:
`mirror drain`, install with `mirror update` (issue #105), start, migrate, catch up. The next node starts only after
the last one answers 200 on `/readyz`. `mirror cluster status` exits 0 only when every node is ready, so a script
can wait on it.

The way back of decision 0030, restoring the backup and starting the old binary, does not hold for a member of a
cluster: a restored database has forgotten votes and commands (dissertation, section 3.8). In a cluster the way back
is: remove the node, install the old version if the cluster version allows it, and join again as a new node.

## Copying often requested files between nodes

A file that clients ask for often is copied to the other nodes before a client asks there. Clients always come first.

- One budget per node covers background work: copies to and from peers, and the scrub above the rate it needs to
  finish within `cache.scrub_interval` ([storage](09-storage-and-cache.md#scrub)). The scrub's floor is the one thing
  that load cannot push to zero.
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
- A node holds the address only while it is the holder and its confirmation is fresh. It renews the address with a
  lifetime of 3 seconds after every confirmation (`valid_lft` in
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

Every row reaches the operator through the status endpoint and the metrics port
([decision 0039](../decisions/0039-alerts-through-a-status-endpoint-and-metrics.md)), the terminal UI, and
`mirror cluster status`. Issue #109 owns the full list of alerts.

| Code | Raised when | Clears when |
|---|---|---|
| `cluster-port-open` | an operator opened the cluster port | an admin acknowledges it |
| `node-not-serving` | a node holds no fresh confirmation for 1 minute | it holds one again |
| `cluster-no-spare` | the cluster can lose 0 nodes while it has more than one node: a voting node is down, or there are two full nodes | the cluster can lose 1 node; for two full nodes it shows as a note |
| `cluster-even` | an even number of voting nodes for more than 10 minutes: a change is stuck between its two steps | the number is odd again |
| `node-unreachable` | no contact with a node for 5 minutes; after 24 hours it is raised again as urgent | contact is back, or a person removed the node |
| `node-behind` | a node that joined or returned has not caught up for 10 minutes | it caught up |
| `version-skew` | nodes run different versions for more than 24 hours, or the cluster version is below what every node supports | one version on every node, and the cluster version raised |
| `leader-unstable` | more than 3 changes of the leader in 1 hour | 1 hour without a change |
| `link-slow` | a round trip between voting nodes above 50 ms | 10 minutes below |
| `config-differs` | the agreed settings in the file of a node differ from the agreed state | the file and the state agree |
| `failover-address-conflict` | the failover address answers from another node than the holder, or not at all | the check passes |
| `recovered` | a recovery ran | an admin reviewed the listed changes |

## Commands

Every command reaches the running mirror through the local socket
([decision 0034](../decisions/0034-local-socket-for-commands.md)) and writes an audit log entry when it changes
something. The exit codes are those of [configuration](07-configuration.md#commands). Every action of the terminal UI
is also a command ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)).

| Command | Does | Refused when |
|---|---|---|
| `mirror cluster status [--detail]` | Nodes with kind, state, version, last contact, and how far behind; how many nodes the cluster can lose; open alerts. `--detail` adds terms, voting, and the confirmation of each node. Exit 0 only when every node is ready. | mirror is not running |
| `mirror cluster port open <address> [--port <n>]` | Opens the cluster port without a restart. | the address is not on the host, or the port is in use |
| `mirror cluster port close` | Closes it. | the node has other nodes in its cluster |
| `mirror cluster add [--serve-only]` | Prints a join code on stdout, once. | the cluster port is closed, or the node has no fresh confirmation |
| `mirror cluster join <address> --token-file <file>` | Joins the cluster at the address. | the node holds agreed state of its own, the file can be read by others, or the code is used or expired |
| `mirror cluster maintenance <node> [--end]` | Moves leadership and vote away and prints `safe to stop`; `--end` returns the node. | the step would leave no majority |
| `mirror cluster remove <node>` | Removes a node for good, after a typed confirmation. | the voting nodes left and reachable would be no majority |
| `mirror cluster recover [--plan]` | The [recovery](#recovery-after-a-lost-majority); `--plan` only prints what the node holds. | the node is part of a majority |
| `mirror cluster lb-config` | Prints a load balancer configuration for the cluster. | |
| `mirror drain [--force]` | The [drain](#maintenance-and-drain). | the voting nodes left would be no majority, without `--force` |
| `mirror failover-address enable <address>`, `disable` | Writes the file of the helper and enables or disables its unit. As root. | not Linux; the address is not in the subnet of an interface |

## Settings

Agreed settings live in `[cluster]` and go through the log; start settings of the node live only in the file of that
node ([configuration](07-configuration.md#where-a-setting-lives)). The reference gets these keys when cluster mode is
built, and the duration type gets the units `s` and `ms` with them.

| Key | Kind | Default | Allowed values |
|---|---|---|---|
| `cluster.name` | agreed | not set | the host name clients use for the cluster: the load balancer, the failover address, or a DNS name. It goes into the server certificate of every node. |
| `cluster.confirmation_age` | agreed | `"5s"` | `"0"` (a question for every batch) or longer; the upper limit is an [open decision](#open-decisions) |
| `cluster.max_voters` | agreed | `5` | `5` or `7` |
| `cluster.promote_after` | agreed | `"30s"` | `"10s"` to `"10m"` |
| `cluster.heartbeat` | agreed | open decision | set with the default |
| `cluster.election_timeout` | agreed | open decision | set with the default |
| `cluster.copy` | agreed | `true` | `false` turns copying between nodes off; the scrub keeps its budget |
| `cluster.copy_share` | agreed | `"10%"` | `"0%"` to `"50%"` of `cache.max_size` |
| `cluster.failover_address` | agreed | not set | an IP address; Linux nodes only |
| `drain.notice` | node | `"0"`; `"10s"` when the node names a load balancer | `"0"` to `"5m"` |
| `drain.timeout` | node | `"60s"` | `"0"` to `"1h"` |
| `background.max_parallel` | node | `4` | `1` to `64` |
| `background.max_share` | node | `"40%"` | `"1%"` to `"90%"` of the highest transfer rate the node measured |
| `background.max_rate` | node | not set | a size per second |
| `<port>.proxy_protocol_from` | node | empty | IP addresses or prefixes of load balancers; `repository` and `user` only |

The cluster port has no key ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)). The values that
`docs/concepts/03-security-defaults.md` lists, the confirmation age and the failover address, change only by its rules.

## Rules for the design of a single node

These rules hold from the first version, so that cluster mode needs no rebuild. Already written: every change to
agreed state is a command applied in order, applying is deterministic, agreed state and node state are in separate
tables, audit log entries carry a node id, a sequence number, and the hash of the entry before, and a node id is
never reused ([architecture](06-architecture.md#agreed-state-and-node-state)); only the serving process writes the
database ([decision 0034](../decisions/0034-local-socket-for-commands.md)); check 0 of the
[policy](04-policy-model.md#order-of-checks). New:

| Rule | Why | Document to change |
|---|---|---|
| Nothing that decides a request is cached without the applied index it was built from | a compiled policy or a filtered version list from before a block is not used after it | 06 and 09 |
| A restored database never rejoins under its old node id | a restored node has forgotten its votes and commands | the downgrade steps of issue #103 |
| The agreed tables have a digest, computed in a fixed order over plain values | nodes that differ are found, and a full copy is checked | 06 |
| Secret fields are encrypted in `store`, below the apply function | the apply uses no random number | 06 |
| Every setting is marked agreed or node; a setting that the nodes must share is agreed | a node with its own value would break the serving rule | 07 and the reference: `[cluster]`, `[drain]`, `[background]` |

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
| Clocks at different rates, and a clock that stops | that the window of the serving rule holds within its assumptions, and how far it grows when they break |
| History check over every run | a hash record never has two values; after "in force on every node" for command i, no node decides with a state before i; at most one leader per term; a committed command is never lost; nodes at the same index have the same digest |
| Check of the design against the [published specification](https://github.com/ongardie/raft.tla), and a model of the serving rule and of the two-step change of a vote | errors in the design before code; the serving rule has no published specification |
| Fuzzing of the message decoder, the log reader, and the reader of the full copy | panics and broken rules on hostile input from a peer |
| Real processes on one host, a proxy that drops and delays, and hard kills | the parts the simulation replaces: SQLite, sync to disk, TLS |
| A recorded log replayed by two versions of the binary | an apply that gives another result after an upgrade |
| The copy controller as a function of state, signal, and time | the hard limits are never passed; one bad interval halves the slots; a blocked or quarantined file is never copied under any order of events |

## Open decisions

The design rests on decisions 0032, 0033, and 0036 to 0040. These points are open:

| Decision | Options | Trade-off | Recommendation |
|---|---|---|---|
| Milestone of cluster mode | (a) a milestone after v0.5; (b) after v1.0.0; (c) earlier | (a) the single-node rules hold from v0.1, and the commands and keys are added before v1.0.0 freezes them; (b) the freeze comes first, and cluster keys arrive as additions; (c) the tests come first and delay the package types | (a) |
| Replacing a failed voting node by a standby | (a) a prompt that a person confirms; (b) automatic after a set time | (a) a person waits at night, and the cluster can lose 0 nodes until then; (b) more automatic code of membership, the class with the worst record | (a) in the first version: the failed node is demoted and stays a member, then the standby gets the vote |
| Heartbeat and election timeout | values for `cluster.heartbeat` and `cluster.election_timeout` | short values change the leader faster and need a round trip far below them; long values suit links between sites | 100 ms, and 1 to 2 s with Pre-Vote |
| Where the CA key lives | (a) voting nodes only; (b) every full node | (a) at most five machines, as decision 0036 says, and a recovery on a standby has no CA key, so clients need a new CA certificate; (b) a standby can take over at once, and every full node holds the key | (a), and in a cluster of two full nodes also the standby, because it is the only node a recovery can run on |
| Agreed settings in the files of several nodes | (a) `mirror config reload` on one node proposes the file's agreed settings, a start never does, and a node whose file differs raises `config-differs`; (b) agreed settings in files are refused in a cluster; (c) every start proposes them | (a) keeps the file as the whole truth for teams that deploy one file to every node; (b) loses that; (c) a node with an old file rolls a change back at its start | (a); `database.ignore_settings` then becomes agreed |
| Audit log entries of served files | (a) each node sends its entries to the voting nodes in the background, over the cluster port; (b) a search asks every node at the time | (a) a lost disk does not lose who pulled what, and the voting nodes store every entry; (b) no second copy, and a node that is down cannot answer | (a) |
| Idle time of a session | (a) each node judges by its own last use; (b) nodes share last uses every minute | (a) a browser that moves between nodes is logged out early; (b) the idle timeout holds within a minute | (b) |
| Failed-login counters | (a) per node, as today; (b) the leader counts, because a login is a write and reaches the leader anyway | (a) an attacker gets one series of tries per node; (b) a change of the leader starts the wait again | (b); the disabled password stays a command |
| Upper limit of `cluster.confirmation_age` | (a) 30 s; (b) none | a long value lets a cut-off node serve old state for that long, which is the breach the rule exists to stop | (a) |
| Factor for the leader's wait | (a) 1.25, fixed; (b) a setting | (a) covers clock rates 25% apart and costs a longer wait only while a node is cut off | (a), checked in the model |
| Which versions run together, and who raises the cluster version | (a) a version and the one before it, raised by a person; (b) the same, raised by mirror a set time after the last node was upgraded | raising closes the way back | (a) |
| Formats of `mirror cluster lb-config` | which load balancers it writes for | each format is code to test against that product | decided with the code |
| How the specification check runs | (a) the model checker of the specification as a pinned development tool ([decision 0013](../decisions/0013-pinned-development-tools.md)); (b) an exhaustive search over a small model, written in Go | (a) checks the published specification as it is, and adds a tool that needs a Java runtime; (b) no tool, and a second model to trust | (a) for the published specification, (b) for the serving rule |
| A member that only votes, for sites with two machines | a later decision ([decision 0036](../decisions/0036-mirror-assigns-the-kinds-of-nodes.md)) | it changes the algorithm and needs its own model check | not in the first version |
