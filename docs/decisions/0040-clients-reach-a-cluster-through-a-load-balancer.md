# 0040: Clients reach a cluster through the operator's load balancer, or through one failover address

## Context

Package clients know one URL and do not learn a list of servers. When several nodes serve
([decision 0033](0033-cluster-with-a-quorum-and-own-consensus-code.md)), something has to send each client to a node
that may serve. Tests with real clients showed: a refused connection moves every tested client to the next address at
once, an HTTP 503 moves none of them, and a host that gives no answer costs each client its own timeout.

Alternatives considered:

- A load balancer inside mirror. It is one more single point of failure, and two of them need the same answer again.
- One DNS name with a record per node. A host that is off leaves a dead record that a person has to remove, and the
  clients choose the node.
- A pool of failover addresses spread over all nodes. It spreads load, and every node then needs the right to take
  addresses of the network.

## Decision

Decision: the operator puts a load balancer in front of the nodes, and mirror gives it what it needs; for sites
without one, mirror can hold one failover address on Linux, because companies that run a cluster already run load
balancers, and one address that moves covers the small sites without a balancer in mirror.

What every node provides:

- Bare endpoints without a token and without content: `/livez` (the process answers) and `/readyz` (this node may
  serve now), on the repository port and the user port.
- A node that may not serve closes its repository and user listeners and its idle connections, so that a simple TCP
  check works too. A single node never closes them for a policy reason.
- Writes on the user port and the admin port are passed to the leader inside the cluster. mirror never answers with a
  redirect to another node.
- The client address is taken from the [PROXY protocol](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt)
  or a forwarded header only from load balancers the operator named.
- A command prints a load balancer configuration for the cluster, and a drain before a restart takes the node out
  first.

The failover address:

- Off by default, Linux only in its first version, and useful from three voting nodes on.
- The cluster decides which node holds it. A node that may not serve gives it up. It does not move back by itself.
- The two network rights it needs are held by a small helper process with its own service unit, never by the server.
  The helper takes the address from a file that only root can change and knows two requests: hold and release.
- The address is added with a lifetime, so the system removes it when the server stops renewing it.

## Consequences

- No load balancer and no DNS server in mirror.
- In clouds that filter address announcements, the provider's load balancer is the way, and the failover address stays
  off.
- With the failover address one node receives all client connections. It is a fallback, not load distribution.
- The bare `/healthz` of the concept documents is replaced by `/livez` and `/readyz`.

## Status

Accepted.
