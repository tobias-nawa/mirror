# 0017: Strict defaults, and the operator sets the policy

## Context

The question came up whether an admin may relax the age checks for a whole package without an end: an allow entry
that names a package and not one version, or a cooldown for one package that is shorter than the cooldown of its
mirror. Such a rule also lets a later, hijacked release of that package through at once.

Alternative considered: allow entries name one exact version, and a package cooldown can only be longer.

## Decision

Decision: mirror ships strict defaults, and an admin can set the policy of an installation, including an allow entry
for a whole package and a shorter cooldown for one package, because organizations have their own rules and mirror
cannot know them.

- An entry or a setting that relaxes the policy needs a reason and is written to the audit log.
- The defaults do not change: the allow list is empty and the cooldown is 3 days
  ([decision 0005](0005-default-cooldown.md)).
- This covers policy. It does not cover the rules that are never negotiable in [AGENTS.md](../../AGENTS.md): no setting
  serves unverified bytes, accepts a changed hash, or turns fail closed into fail open. An allow entry lifts the
  publish time check and the cooldown, and no other check.

## Consequences

- A hijacked release of an allowed package passes the cooldown. The malware feed, the deny list, and the hash record
  still apply to it.
- A design question of the form "may an admin configure this part of the policy" is answered with a strict default
  and a setting.

## Status

Accepted.
