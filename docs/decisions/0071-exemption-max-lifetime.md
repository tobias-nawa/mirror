# 0071: An exemption lives at most 30 days, and never past the end of the cooldown it lifts

## Context

An exemption lets one exact version through the publish time check and the cooldown until its expiry
([the policy model](../concepts/04-policy-model.md)). The approver chooses the expiry. Without a limit, an approver
can set it years ahead, by mistake or on purpose, and the exemption then stays in force long after anyone remembers
why it exists.

A version blocked with `cooldown-active` is served without the exemption once its cooldown ends. From then on the
exemption lifts nothing for it. It only matters again if a later fact blocks the version with a code it lifts, such
as a pinned publish time that an operator corrects. An exemption that outlives the cooldown is a standing permission
nobody asked for.

A version blocked with `publish-time-missing` has no cooldown end: it stays blocked until an allow entry or an
exemption lets it through.

Alternatives considered:

| Option | Effect |
|---|---|
| No cap | The approver alone bounds the lifetime. One hurried or taken-over account can grant an exemption without an end in practice. |
| A cap by setting only | Bounds every exemption, but one for a version in its cooldown can still outlive the cooldown by weeks and then lift a later block. |
| A cap by setting, and the end of the cooldown for a version in its cooldown | Bounds every exemption, and ends one for a version in its cooldown when it stops being needed. |

## Decision

Decision: a new setting `policy.exemption_max_lifetime`, default 30 days, range 1 hour to 365 days, global only and
applied at a reload, caps the time from the approval to the expiry. For a version blocked with `cooldown-active`,
the expiry is also capped at the end of its cooldown. An expiry past either cap is refused with `invalid-request`
and a fixed message that names the cap; mirror does not shorten it silently. Because 30 days and the cooldown end
both bound the exemption, an approver who needs longer for a version without a publish time raises the setting,
which is written to the audit log with the config change.

The cap holds for an approval of a request and for a grant without a request. Shortening an exemption only moves
the expiry earlier, so it needs no cap. Exemptions of the config file (`[[exemptions]]`) are written by an admin
with a reload and are not capped.

## Consequences

- An exemption ends on its own within 30 days by default, so a forgotten one does not stay.
- A version in its cooldown gets an exemption that ends with the cooldown at the latest. The web UI proposes that
  time.
- A version without a publish time needs a new exemption each 30 days, or an allow entry with a reason, or a raised
  setting.
- A reload that lowers the setting does not shorten exemptions already granted; it applies to the next approval.

## Status

Accepted.
