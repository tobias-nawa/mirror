# 0072: The CA of mirror may sign only for the names it was created for

## Context

mirror creates its own certificate authority ([decision 0019](0019-tls-on-by-default.md)). A client that trusts the
CA certificate trusts every certificate its key signs. Whoever steals `ca.key` can pose as any host, such as a
public registry, to every client of this mirror.

Name constraints ([RFC 5280, section 4.2.1.10](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10)) in the CA
certificate limit the host names and IP addresses it may sign for. RFC 5280 does not apply the extensions of a trust
anchor (section 6.1); [RFC 5937](https://www.rfc-editor.org/rfc/rfc5937) says how a client may. Whether a client
does was tested with the real clients: a CA constrained to one host name, `127.0.0.1`, and `::1`, and server
certificates inside and outside the constraints.

| Client | Package clients that use it | Allowed names | Other names |
|---|---|---|---|
| Go `crypto/x509` | `go`, Docker, Podman | accepted | refused |
| OpenSSL | curl, pip, npm, Cargo, .NET (NuGet) on Linux, DNF | accepted | refused |
| GnuTLS | APT | accepted | refused |
| Firefox | browser | accepted | refused |
| Java (JSSE) | Maven, Gradle | accepted | accepted: Java ignores the constraints of a trust anchor |

Java enforces the same constraints in an intermediate CA certificate. Chrome, Safari, and the trust stores of macOS
and Windows were not tested.

Alternatives considered:

- No constraints. A stolen key signs for any name.
- Constraints that are not critical. A client that does not know the extension would trust the CA for any name. Every
  tested client knows it, and RFC 5280 requires the extension to be critical.
- A setting for wider constraints, such as a parent domain. A new name would need no new CA, but the operator would
  choose how much the CA may sign, and a wide domain protects less.
- A constrained intermediate CA under a root whose key is deleted after it signs. Java would enforce the
  constraints too. It adds a second CA file, a second certificate in every handshake, and a change to how the key
  reaches the voting nodes ([decision 0055](0055-node-keys-joins-and-the-ca-key.md)), so it needs a decision of its
  own.

## Decision

Decision: the CA certificate carries critical name constraints that permit exactly the host names and IP addresses of
`tls.names` at its creation, because a stolen CA key then cannot sign a certificate for another name that the
clients accept, and every tested client accepts the allowed names.

- Each host name of `tls.names` is a permitted host name. RFC 5280 extends it to every name below it:
  `mirror.example.com` permits `node-a.mirror.example.com`.
- Each IP address of `tls.names` is a permitted range of that one address (`/32` or `/128`).
- Without a host name in `tls.names`, the CA excludes every host name; without an IP address, it excludes
  `0.0.0.0/0` and `::/0`. RFC 5280 leaves a kind of name without a constraint open, and the
  [CA/Browser Forum Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/requirements/),
  section 7.1.2.5.2, close it this way.
- mirror refuses to start with a CA certificate that does not limit both host names and IP addresses in a critical
  extension.
- mirror never signs a server certificate for a name outside the constraints. A start with such a name in
  `tls.names` fails, and a reload with one is refused and keeps the current certificate. Each message names the name
  and the constraints.

The constraints are part of the CA certificate that clients trust, so they change only with a new CA:

- A change of `tls.names` within the constraints, such as a name below a host name of the CA, needs a reload, and
  clients keep the CA certificate.
- On a single node, a name outside the constraints needs a new CA: move `ca.crt` and `ca.key` away and restart.
  mirror creates a CA for the `tls.names` of that start, and every client needs the new CA certificate.
- In a cluster, `cluster.name` and the agreed names of every node must lie within the constraints of the CA of the
  first node. The operator lists `cluster.name` in the `tls.names` of the first node before its first start, and
  names nodes below it. The leader refuses to agree a name outside the constraints, at a join and with
  `mirror cluster names`, and says so.
- `mirror cluster rotate-ca [<name>...]` creates the new CA for `cluster.name`, the agreed names of every node, and
  the names given to it. A name outside the old constraints is given to `rotate-ca` first and agreed after
  `--finish`.

## Consequences

- `tls.names` is set before the first start. The CA of the defaults may sign only for `localhost`, the names below
  it, `127.0.0.1`, and `::1`.
- A name outside the constraints costs a new CA certificate on every client.
- Maven, Gradle, and other Java clients connect, but the constraints do not protect them: a stolen key still signs
  for any name that they accept.
- Clients on OpenSSL also check the common name of a certificate without other names against the constraints, so a
  stolen key cannot use that fallback either.

## Status

Accepted.
