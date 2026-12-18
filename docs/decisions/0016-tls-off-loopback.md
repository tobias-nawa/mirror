# 0016: A port off loopback needs TLS

## Context

Tokens, passwords, and session cookies cross the network on every port. Clients already expect HTTPS: the `go` command
applies credentials from `GOAUTH`, including a netrc file, only to HTTPS requests
([Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth)), and a browser sends a cookie with the
`Secure` attribute only over HTTPS or to `localhost`
([MDN, Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)).

Alternatives considered:

- Plain HTTP unless a certificate is configured. Without configuration, secrets cross the network in clear text and
  nothing says so.
- A self-signed certificate that mirror creates at the first start. Clients do not trust it, and the quick fix is to
  turn off verification in the client.

## Decision

Decision: a port that listens on an address other than loopback needs TLS, either a certificate and key for that port
or a setting that says a reverse proxy in front of mirror ends TLS, because a secret then crosses a network in clear
text only where the operator wrote that choice down.

- Without a config file, every port binds to loopback and speaks plain HTTP. The default address of the repository
  port is therefore loopback, not all addresses.
- A port on another address with neither a certificate nor the reverse proxy setting stops the start, with a message
  that names the port and the two ways to fix it.
- The reverse proxy setting is set per port.

## Consequences

- A first test on one machine needs no certificate.
- Serving other machines takes one more step: a certificate, or a reverse proxy and the setting that names it.
- With a reverse proxy, the address of the client comes from a header of the proxy. Which proxy addresses mirror
  trusts for that header is a setting, so a client cannot write its own address into the audit log.
- mirror does not create certificates. Getting them automatically is not part of this decision.
- The installer asks how the ports are reached and writes the matching settings.

## Status

Superseded by [0018](0018-tls-default-off-loopback.md).
