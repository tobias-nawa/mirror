# 0058: The confirmation age is at most 30 seconds, and the wait of the leader is fixed

## Context

A node answers package requests only while it holds a confirmation of the leader that is at most 5 seconds old by
default ([decision 0037](0037-a-node-serves-only-with-a-fresh-confirmation.md)). An operator can set the age, down to
0. The leader reports a change as in force on every node when each node applied it, or when 1.25 times the
confirmation age has passed on the leader's clock since the node's last question that the leader answered with an
older index. The factor covers clocks that run at rates up to 25% apart. Decision 0037 named no upper limit for the
age and did not say whether the factor is a setting.

Alternatives considered:

- No upper limit. A site with slow links between nodes could raise the age. A cut-off node then acts on old state,
  such as without a block or with a revoked token, for as long as the age.
- The factor as a setting. A host with a clock that drifts more could raise it. An operator could also lower it, and
  the leader would then report a change in force while a cut-off node still decides without it.

## Decision

Decision: `cluster.confirmation_age` accepts `"0"` to `"30s"`, and the factor of the leader's wait is fixed at 1.25,
because both values bound the time in which a cut-off node acts on old state, and no setting may widen that bound
past what the model check covers.

- A value above 30 seconds stops the start and a reload, and the admin API refuses it, with the allowed range.
- The model check of the serving rule covers clock rates up to 25% apart
  ([decision 0060](0060-model-check-with-tla-tools.md)).

## Consequences

- A cut-off node acts on old state for at most about 37.5 seconds, and for at most about 6 seconds with the default.
- Sites whose links need more than 30 seconds without contact are not served by one cluster across those links.
- A machine whose clock rate drifts by more than 25% breaks the report "in force on every node"; it does not break the
  rule that a node without a fresh confirmation serves nothing.
- `docs/concepts/03-security-defaults.md` names the range.

## Status

Accepted.
