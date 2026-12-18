# 0014: MIT license, not a copyleft license

## Context

mirror was started under the MIT license. The question came up whether a copyleft license would protect the project
better now that code can be rewritten with a language model to hide where it came from.

Alternatives considered:

- GPL-3.0: a changed version that is distributed must be released under the same license. It does not cover a
  hosted service.
- AGPL-3.0: also covers a hosted service. Some organizations do not allow AGPL software.

## Decision

Decision: mirror stays under the MIT license, because every organization can run, change, and embed it without a
license review, and because copyleft gives little protection in the case that raised the question.

- A rewrite with a language model hides the origin under any license. Copyleft only helps when the copy can be
  proven.
- Copyleft is enforced through copyright. A large part of mirror is written with AI tools, and how far such code is
  protected by copyright is not settled.
- A closed product built on mirror is accepted.

## Consequences

- Anyone can build a closed product or service on mirror. The license notice must stay.
- Contributions come in under MIT (inbound = outbound, see
  [CONTRIBUTING.md](../../CONTRIBUTING.md#rights-and-dependencies)). MIT code can be used in a GPL or AGPL work, so
  later versions can still move to a copyleft license. Versions released before such a move stay MIT.
- A later move has a cost: earlier contributors can object, and the code released before it stays free to take. The
  cheapest time to change this decision is before the first release.

## Status

Accepted.
