# 0023: The OIDC login is our own code on the standard library

## Context

Teams log in through their OIDC provider ([decision 0008](0008-teams-from-the-first-version.md)). mirror needs one
flow of [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html): the authorization code flow.
The Go standard library has the HTTP client, JSON, and the signature algorithms, but no OIDC client.

Alternatives considered:

- A third-party OIDC module. The checks are written and maintained, but it brings three further modules into the
  build, and its token library handles far more formats than one ID token needs
  ([decision 0001](0001-go-static-binary-few-dependencies.md)).
- Our own code without a signature check. Core section 3.1.3.7 allows it when the ID token comes straight from the
  token endpoint over TLS. Then one layer alone, the TLS connection, stands between a forged token and a login.

## Decision

Decision: mirror implements the OIDC login itself on the standard library and checks the signature of every ID
token, because the needed part is small and fixed, and a login must not depend on the TLS connection alone.

- Only the authorization code flow, always with PKCE and the method `S256`
  ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)), `state`, and `nonce`.
- The list of signature algorithms is fixed in the code: `RS256`, which every provider has to offer
  ([Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html), section 3), and `ES256`. The algorithm
  is never taken from the token alone: a token with another algorithm, or with none, is refused.
- The checks of Core section 3.1.3.7 on issuer, audience, expiry, and nonce are all done, and a failed check ends
  the login.
- A client with a client secret and a client without one both work.
- Every request to the provider goes through the SSRF-safe client.

## Consequences

- Parsing and checking the token is security code of our own. It has test vectors for every check, tests against a
  mock provider that sends wrong tokens on purpose, and a fuzz target.
- Providers that sign only with another algorithm do not work until the list grows by a decision.
- Other flows and logout at the provider are not part of the first version.
- If the code outgrows what one reviewer can check, a module is decided again with a new record.

## Status

Accepted.
