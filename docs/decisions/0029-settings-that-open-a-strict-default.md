# 0029: Which strict defaults have a setting

## Context

Defaults are strict, and the operator sets the policy ([decision 0017](0017-operators-set-their-policy.md)). The
concept documents left open for seven rules whether a setting exists. A rule without a setting is one that protects
the integrity of what mirror serves, or the link between a change and the user who made it.

## Decision

Decision: six rules get a setting that is off by default, and one rule gets none, because an operator knows the
own network and team, and no operator gains from a file whose hash changed.

| Rule | Default | Setting |
|---|---|---|
| Token on the repository port | required | Per mirror, a pull without a token can be allowed. It then works for every file the mirror serves, also for a file mirror has to fetch first. Every check stays in force, the cache limits and the request limits bound the use of the disk, and the audit log names the address in place of a token. mirror warns at every start when such a mirror is served on an address that is not loopback. |
| Login on the user port and the admin port | required | None. Every change belongs to a user or a token. |
| Address and scheme of an upstream | public addresses, HTTPS | An admin names the exact host of an upstream on a private address, and can give a file with the certificate authority of that host. For such a named host on a private address, plain HTTP can be allowed, with a warning at every start and an entry in the audit log. Plain HTTP to a public address has no setting. |
| Private namespace | never asked from an upstream, on any mirror | A setting names the one mirror that serves the namespace from an internal upstream. Every other mirror keeps blocking it. |
| Version that the feed reports as malware | blocked | A setting lets a security admin release one exact version, with an owner, a reason, and an expiry date. Each release raises an alert. A whole package is never released. |
| Dry run | has an end time, and blocking starts when it passes | An admin can set a dry run without an end, with a reason. |
| Approval of an exemption | by another user than the one who asked | A setting lets a security admin or an admin approve an own request. Each such approval raises an alert. |
| Changed hash of a known version | blocked | None. The hash record is not replaced, and the version stays blocked. |

## Consequences

- Over plain HTTP, someone in that network can change the metadata that carries the hashes, so the first hash record
  of a version can be wrong. The warning says so, and the default stays HTTPS.
- A mirror that allows pulls without a token has no record of which person or machine pulled a file, only of the
  address.
- With a release of a reported version, a wrong click serves reported malware. The expiry date and the alert bound
  that.
- An installation with one person has no second approver in any design. The alert is the control that remains.
- A version whose hash changed for a legitimate reason stays blocked, and users take another version.
- Every setting in this record is written to the audit log when it changes.

## Status

Accepted.
