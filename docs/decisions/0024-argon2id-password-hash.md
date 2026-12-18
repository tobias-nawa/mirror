# 0024: Passwords are hashed with Argon2id

## Context

Local accounts and the break-glass admin log in with a password. A password is the one secret in mirror that a
person picks, so a stolen copy of the database must make guessing expensive. The standard library of the pinned Go
version has PBKDF2 (`crypto/pbkdf2`) and no Argon2.

Alternatives considered:

- PBKDF2-HMAC-SHA256 from the standard library with 600,000 iterations. No dependency, and the
  [OWASP password storage cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
  accepts it where FIPS 140 is required. A guess needs no memory, so guessing in parallel on graphics cards is cheap.

## Decision

Decision: mirror hashes passwords with Argon2id ([RFC 9106](https://www.rfc-editor.org/rfc/rfc9106)) from
[`golang.org/x/crypto/argon2`](https://pkg.go.dev/golang.org/x/crypto/argon2), because every guess needs the
configured memory, which makes guessing in parallel expensive, and the module comes from the Go project.

- The starting values are the minimum of the OWASP cheat sheet or stronger: 19 MiB of memory, 2 iterations, and
  1 thread.
- Each stored hash carries its algorithm, its values, and its salt. After a change of the values, a password is
  hashed again at the next successful login.

## Consequences

- One dependency, `golang.org/x/crypto`, with a pin and a license entry
  ([decision 0001](0001-go-static-binary-few-dependencies.md)). Only the packages that Argon2id needs are compiled in.
- Each login attempt costs the configured memory. The limit on failed logins bounds the number of attempts that run
  at the same time.
- An installation that needs FIPS 140 cannot use this hash. A second algorithm would need its own decision.

## Status

Accepted.
