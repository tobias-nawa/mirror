# 0081: A moved OCI tag serves its recorded digest for the length of the cooldown

## Context

[Decision 0005](0005-default-cooldown.md) gave OCI images no cooldown and pinned tags to digests instead. The
distribution specification has no field for the time a tag was pushed, so a cooldown counted from a publish time
cannot exist. What a client gets when a tag points to another digest later was open decision 5 of
[the security defaults](../concepts/03-security-defaults.md).

A pull by digest names the content: mirror checks the bytes against the digest, and nobody can change what a digest
means. A pull by tag does not: whoever can push to the upstream repository can point the tag at other content, as
the version tags of a GitHub Action were in CVE-2025-30066. The moved tag is the attack path, not the digest.

Alternatives considered:

| Option | Effect |
|---|---|
| a. The new digest, with an alert | The moved content reaches clients before anyone has read the alert. |
| b. The recorded digest, until an admin accepts the move | Tags that move by design, such as `latest`, wait for an admin on every update. |
| c. A block, until an admin accepts the move | Builds that use the tag stop. |
| d. The recorded digest for the length of the cooldown, counted from the first sight of the new digest | A moved tag reaches clients after the cooldown without a person, like a new version of another package type. Both digests are kept for that time. |

## Decision

Decision: a tag serves the digest it pointed to until the new digest has been seen for the length of the cooldown,
then the new one, because the moved tag is the path of the attack and the cooldown gives the same time to find it
as for a new version of any other package type.

- The cooldown of OCI mirrors is `policy.cooldown`, 3 days by default, with the levels and the range of the other
  package types. It replaces the OCI part of decision 0005. It counts from the first time mirror saw the tag point
  to the new digest; that time is pinned like a publish time
  ([decision 0043](0043-publish-time-pinned-at-first-sight.md)).
- A pull by digest is never delayed: its bytes are checked against the digest.
- A tag mirror sees for the first time is served at once: there is no earlier digest to hold.
- Each move writes an audit log entry. The alert `tag-moved` has the severity `info` and folds into one alert per
  mirror until a person acknowledges it, so tags that move often, such as those of official images, do not flood
  the alerts.
- An admin accepts a move before the end of the cooldown with an exemption on the new digest, under the rules of
  every other exemption. An exemption on the tag would accept any digest the upstream names while it is in force,
  also a later move to other content.

## Consequences

- The security defaults table gets a cooldown row for OCI, and open decision 5 is decided.
- mirror keeps the first sight of each digest of a tag, and the manifest of the recorded digest, until the cooldown
  of the new one ends.
- A security fix pushed under an existing tag reaches clients after the cooldown, or earlier with an exemption.

## Status

Accepted.
