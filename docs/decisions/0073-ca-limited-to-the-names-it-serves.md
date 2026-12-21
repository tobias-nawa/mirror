# 0073: The CA of mirror may sign only for the names it was created for

## Context

mirror creates its own certificate authority ([decision 0019](0019-tls-on-by-default.md)). A client that trusts the
CA certificate trusts every certificate its key signs. Whoever steals the key can pose as any host, such as a public
registry, to every client of this mirror.

Name constraints ([RFC 5280, section 4.2.1.10](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10)) in a CA
certificate limit the host names and IP addresses it may sign for. RFC 5280 does not apply the extensions of a trust
anchor (section 6.1); [RFC 5937](https://www.rfc-editor.org/rfc/rfc5937) says how a client may. The real clients were
tested with server certificates inside and outside the constraints:

| Client | Package clients that use it | Constraints in the trusted CA certificate | Constraints in an intermediate |
|---|---|---|---|
| Go `crypto/x509` | `go`, Docker, Podman | applied | applied |
| OpenSSL | curl, pip, npm, Cargo, .NET (NuGet) on Linux, DNF | applied | applied |
| GnuTLS | APT | applied | applied |
| Java (JSSE) | Maven, Gradle | ignored | applied |
| Firefox | browser | applied | applied |

Every client accepted the allowed names in both forms. Chrome, Safari, and the trust stores of macOS and Windows were
not tested.

A CA whose `tls.names` holds only IP addresses excludes every host name. GnuTLS and Java then also check the common
name of a server certificate without a host name against that exclusion: they refused a server certificate with the
common name `mirror` and only IP addresses, which Go, OpenSSL, .NET, and Firefox accepted. With an empty subject every
tested client accepted it:

| Client | Server certificate of an IP-only CA, empty subject | The same with the common name `mirror` |
|---|---|---|
| Go `crypto/x509` | accepted | accepted |
| OpenSSL (curl, Python, Node, .NET on Linux) | accepted | accepted |
| GnuTLS | accepted | refused |
| Java (JSSE) | accepted | refused |
| Firefox | accepted | accepted |

Name constraints limit only the names in a certificate. A certificate for S/MIME, code signing, or client
authentication needs no host name, so a stolen key could sign one that passes every constraint. The extended key
usage of a CA certificate limits the purposes of the certificates below it in some verifiers. Certificates that the
intermediate signed for each purpose, with an allowed name, checked for that purpose against a CA with the purpose
`serverAuth` alone:

| Verifier | Client authentication | S/MIME | Code signing |
|---|---|---|---|
| Go `crypto/x509` (`Verify` with that key usage) | refused | refused | refused |
| OpenSSL (`openssl verify -purpose`) | refused | refused | accepted |
| GnuTLS (`certtool --verify-purpose`) | refused | refused | refused |
| Java (PKIX trust manager `checkClientTrusted`, `CertPathValidator`) | accepted | accepted | accepted |

Java checks the purpose of the end certificate only; PKIX path validation ignores the purpose of a CA certificate.
Every client refuses a certificate without `serverAuth` as a server certificate, by the purpose of that certificate
itself.

Alternatives considered:

- No constraints. A stolen key signs for any name.
- Constraints that are not critical. A client that does not know the extension would trust the CA for any name. Every
  tested client knows it, and RFC 5280 requires the extension to be critical.
- Constraints in one self-signed CA certificate. Java clients would get no protection.
- An intermediate whose root key stays on the host. A stolen root key signs a new intermediate without constraints,
  which Java clients accept.
- A CA without an extended key usage. A stolen key signs certificates for other purposes than TLS servers, which name
  constraints do not limit.
- A setting for wider constraints, such as a parent domain. A new name would need no new CA, but the operator would
  choose how much the CA may sign, and a wide domain protects less.

## Decision

Decision: the CA of mirror is a root certificate and an intermediate certificate that both carry critical name
constraints for exactly the host names and IP addresses of `tls.names` at its creation, the intermediate signs the
server certificates, and the key of the root is dropped after it signed the intermediate, because a stolen key then
cannot sign a certificate for another name that any tested client accepts.

- Each host name of `tls.names` is a permitted host name. RFC 5280 extends it to every name below it:
  `mirror.example.com` permits `node-a.mirror.example.com`.
- Each IP address of `tls.names` is a permitted range of that one address (`/32` or `/128`).
- Without a host name in `tls.names`, the CA excludes every host name; without an IP address, it excludes
  `0.0.0.0/0` and `::/0`. RFC 5280 leaves a kind of name without a constraint open, and the
  [CA/Browser Forum Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/requirements/),
  section 7.1.2.5.2, close it this way.
- The root may sign one level of CA below it, the intermediate none (path length 1 and 0, RFC 5280, section
  4.2.1.9). A stolen intermediate key cannot sign a CA of its own that clients accept.
- The server sends its certificate and the intermediate. Clients trust only the root.
- The root and the intermediate carry the extended key usage `serverAuth` and no other purpose. Go and GnuTLS then
  refuse a certificate below them for S/MIME, code signing, or client authentication, which needs no name, and
  OpenSSL for the first two. Java does not, so the CA must not be trusted for client authentication or signatures.
- The cluster port does not verify node certificates against this CA: the CA may sign only for TLS servers, and Java
  shows that a verifier may ignore that. A node accepts another node by its pinned node key alone
  ([cluster mode](../concepts/10-cluster-mode.md#certificates-and-keys)).
- The constraints cover host names and IP addresses, the names a server certificate of mirror carries. URI, email,
  and otherName constraints stay open: these names serve other purposes than a TLS server, which the extended key
  usage already refuses, and a client that checks a server certificate uses only its host names and IP addresses.
- A server certificate without a host name has an empty subject and critical subject alternative names (RFC 5280,
  section 4.2.1.6). A common name would be checked against the excluded host names by GnuTLS and Java.
- mirror refuses to start unless the CA has the form it creates: a root that signs itself with path length 1, an
  intermediate with another name and key that the root signed, with path length 0, the purpose `serverAuth` alone in
  both, and the same critical constraints in both. The constraints must permit each name alone: no zero-length host
  name, no IP range wider than one address, and no constraint on other kinds of names. A folder with `ca.crt` and
  `ca.key` but no `ca-issuer.crt`, the form of a CA with one level, gets a message that names
  `mirror certs new-ca`.
- mirror never signs a server certificate for a name outside the constraints. A start with such a name in
  `tls.names` fails, and a reload with one is refused and keeps the current certificate. Each message names the name
  and the constraints.

Where the keys and files live, in the folder of `tls.ca_dir`:

| File | Content | Who gets it |
|---|---|---|
| `ca.crt` | the root certificate | every client; its fingerprint is the fingerprint of the CA |
| `ca-issuer.crt` | the intermediate certificate | every client receives it in the handshake |
| `ca.key` | the key of the intermediate, the CA key | nobody; in a cluster, the voting nodes ([decision 0055](0055-node-keys-joins-and-the-ca-key.md)) |
| none | the key of the root | exists only in memory while the CA is created |

The constraints are part of the certificates that clients trust, so they change only with a new CA. A new CA
replaces all three files, and every client needs the new `ca.crt`:

- A change of `tls.names` within the constraints, such as a name below a host name of the CA, needs a reload, and
  clients keep the CA certificate.
- On a single node, `mirror certs new-ca` creates a CA for the `tls.names` of the config file, after a confirmation.
  It deletes the old `ca.key` and keeps the old `ca.crt` and `ca-issuer.crt` in a folder `old-<time>` in
  `tls.ca_dir`: clients may still trust the old `ca.crt`, while the old key has no use left and a copy could only be
  stolen. Once a client trusts the new `ca.crt`, the operator removes the old one from it.
- A running mirror holds a lock on `tls.ca_dir` (`ca.lock`) from its start to its stop. `mirror certs new-ca` refuses
  while any mirror holds it, before the question and again after it, so it never replaces the CA that a running
  mirror signs with, whatever config file or socket that mirror uses. A second mirror on the same folder waits 10
  seconds for the lock, then refuses to start.
- In a cluster, `cluster.name` and the agreed names of every node must lie within the constraints of the CA of the
  first node. The operator lists `cluster.name` in the `tls.names` of the first node before its first start, and
  names nodes below it. The leader refuses to agree a name outside the constraints, at a join and with
  `mirror cluster names`, and says so.
- `mirror cluster rotate-ca [<name>...]` creates the new root, intermediate, and key for `cluster.name`, the agreed
  names of every node, and the names given to it. A name outside the old constraints is given to `rotate-ca` first
  and agreed after `--finish`.

## Consequences

- `tls.names` is set before the first start. The CA of the defaults may sign only for `localhost`, the names below
  it, `127.0.0.1`, and `::1`.
- A name outside the constraints costs a new CA certificate on every client.
- The intermediate cannot be renewed: without the root key, a new intermediate is a new CA. It lives as long as the
  root, 10 years.
- Every handshake carries one more certificate, about 500 bytes.
- Clients on OpenSSL also check the common name of a certificate without other names against the constraints, so a
  stolen key cannot use that fallback either.

## Status

Accepted.
