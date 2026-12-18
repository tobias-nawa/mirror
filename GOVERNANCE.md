# Governance

How mirror makes decisions and what happens if the maintainer is unavailable.

## Model

mirror is a single-maintainer project. The maintainer is `@tobias-nawa` on GitHub. The maintainer makes the final
decisions on scope, architecture, dependencies, security reports, and releases. There is no committee and no voting.

## How decisions are made

- Work starts with an issue. A feature or a change waits for the label `accepted` before a pull request is reviewed.
- Every change to `main` goes through a pull request and is merged by the maintainer with a squash.
- Architecture choices and changes to security defaults are written down as decision records in `docs/decisions/`,
  in the form "Decision: X, because Y". A pull request does not reopen a recorded decision; open an issue with new
  facts instead.
- Disagreements are settled in the issue or in Discussions, with the reasoning written down.

## Becoming a contributor

Anyone can contribute. Read [CONTRIBUTING.md](CONTRIBUTING.md), pick an issue, say so in the issue, and open a pull
request. There is no membership step. There is currently one maintainer, and no process yet for adding another.

## If the maintainer is unavailable

mirror has one maintainer, so the project stops moving if the maintainer does. No successor is named and no handover is
promised. The code is under the MIT license ([LICENSE](LICENSE)), so anyone can fork it and continue under the same
terms.

## Contribution rights

Contributions come in under the project license: opening a pull request confirms the statement in the pull request
template. See [CONTRIBUTING.md](CONTRIBUTING.md#rights-and-dependencies).

## Code of conduct

All project spaces follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
