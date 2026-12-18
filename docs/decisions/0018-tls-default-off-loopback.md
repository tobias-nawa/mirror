# 0018: TLS off loopback is the default, and the operator can turn it off

## Context

[Decision 0016](0016-tls-off-loopback.md) made TLS a rule without a setting for every port that listens on an address
other than loopback. [Decision 0017](0017-operators-set-their-policy.md) says that mirror ships strict defaults and
the operator sets the policy. How traffic is protected on the operator's own network is such a choice: a network can
be isolated, or it can be protected below mirror, for example by a VPN.

Alternative considered: keep the rule of decision 0016 without a setting.

## Decision

Decision: a port that listens on an address other than loopback uses TLS by default, and the operator can choose
plain HTTP for that port in writing, because mirror gives the safe default and the operator answers for their network.

- A port on another address has one of three modes, set per port: a certificate and key for that port, a reverse
  proxy in front of mirror that ends TLS, or plain HTTP.
- The default is strict: with none of the three set, mirror does not start, and the message names the port and the
  three settings. Nothing falls back to plain HTTP by itself.
- mirror logs a warning at every start for each port in plain HTTP mode, and the choice is written to the audit log.
- Without a config file, every port binds to loopback and speaks plain HTTP, as in decision 0016.

## Consequences

- In plain HTTP mode, tokens, passwords, and session cookies cross the network in clear text.
- Clients set limits of their own. The `go` command applies credentials from `GOAUTH`, including a netrc file, only
  to HTTPS requests ([Go modules reference](https://go.dev/ref/mod#private-module-proxy-auth)). A browser sends a
  cookie with the `Secure` attribute only over HTTPS or to `localhost`
  ([MDN, Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)), so a web UI on
  a port in plain HTTP mode needs a session cookie without that attribute.
- With a reverse proxy, the address of the client comes from a header of the proxy. Which proxy addresses mirror
  trusts for that header is a setting, so a client cannot write its own address into the audit log.
- mirror does not create certificates. Getting them automatically is not part of this decision.
- The installer asks how the ports are reached and writes the matching settings.
- This record replaces decision 0016.

## Status

Superseded by [0019](0019-tls-on-by-default.md).
