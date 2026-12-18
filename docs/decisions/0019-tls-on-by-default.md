# 0019: TLS is on by default, with a certificate authority of mirror's own

## Context

[Decision 0018](0018-tls-default-off-loopback.md) left a port on loopback on plain HTTP and made the operator choose a
TLS mode for every other port. That gives two setups, one for a first test and one for real use, and the step between
them can be forgotten. Clients also expect HTTPS: the `go` command applies credentials from `GOAUTH`, including a
netrc file, only to HTTPS requests ([Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth)), so
with a token on every request even a test on one machine needs TLS.

Alternatives considered:

- Decision 0018 as it was.
- One self-signed server certificate. Clients do not trust it, there is nothing to hand to them that stays valid
  when the certificate is renewed, and the quick fix is to turn off verification in the client.

## Decision

Decision: every port uses TLS by default, with a server certificate that mirror issues from a certificate authority
(CA) it creates at the first start, because the safe setup is then the one that needs no setting, and clients keep
verifying.

- Each port has one of four TLS modes: the CA of mirror (the default), a certificate and key of the operator, a
  reverse proxy in front of mirror that ends TLS, or plain HTTP.
- The default holds on every address, loopback included, and also without a config file.
- Plain HTTP is a choice the operator makes in writing. mirror logs a warning at every start for each port in that
  mode, and the choice is written to the audit log.
- The operator gives clients one file, the CA certificate. No client setting that mirror shows turns verification
  off.
- mirror shows the fingerprint of the CA certificate at the start, so the first connection can be checked.
- Without a config file, every port binds to loopback, as before.

## Consequences

- Creating the CA and the certificates needs only the standard library
  ([crypto/x509](https://pkg.go.dev/crypto/x509#CreateCertificate)), so this adds no dependency.
- A first test takes one more step: the client must trust the CA certificate. mirror prints how at the start, and the
  client setup page offers the file and the setting for each client.
- The server certificate must carry the names under which clients reach mirror. Those names are a setting, and the
  setup asks for them.
- A client that trusts the CA trusts every certificate that its key signs. The key is a secret on the host and is
  protected like the database key. Whether the CA certificate can be limited to the names of this mirror with name
  constraints is follow-up work, to be tested with the real clients.
- mirror renews its server certificate by itself. Clients keep the same CA certificate.
- A browser shows a warning until the CA certificate is trusted. A session cookie can carry the `Secure` attribute in
  every mode but plain HTTP ([MDN, Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)).
- With a reverse proxy, the address of the client comes from a header of the proxy. Which proxy addresses mirror
  trusts for that header is a setting, so a client cannot write its own address into the audit log.
- This record replaces decision 0018.

## Status

Accepted.
