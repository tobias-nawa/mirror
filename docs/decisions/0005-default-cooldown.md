# 0005: Default cooldown of 3 days

## Context

A cooldown holds back a new package version until it has been public for a set time. This gives the community and
malware feeds time to find a hijacked or malicious release before it reaches a machine. The cost is that legitimate
releases, including security fixes, arrive later.

## Decision

Decision: the default cooldown for new versions is 3 days, because most hijacked releases are found and removed
within that time, and a longer period mainly delays more security fixes.

Alternative considered: 7 days. A longer cooldown blocks slightly more hijacked releases, but it delays about twice as
many security fixes. Exemptions exist for urgent fixes.

The cooldown can be changed per package type and per mirror.

Decision: there is no cooldown for OCI images and for Linux distribution packages.

- OCI: tags are pinned to digests instead.
- Linux distribution packages: the signed repository metadata is passed through unchanged, and the package manager
  keeps verifying the signatures.

## Consequences

- Changing the default is a change to a security default and needs an accepted issue and a new record.
- An exemption applies to an exact version and has an owner and an expiry date.
- A version with no known publish time is blocked ([AGENTS.md](../../AGENTS.md) rule 2, fail closed).

## Status

Accepted. The part on OCI images is superseded by [0081](0081-oci-tag-moves-wait-for-the-cooldown.md).
