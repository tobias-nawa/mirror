<!-- One topic per PR. The title of this pull request is the commit on main: `type(scope): subject (#n)`, types
     feat fix perf docs test refactor build ci chore revert, `!` or a `BREAKING CHANGE:` paragraph below for a breaking
     change (CONTRIBUTING.md). -->

Closes #

<!-- feat, fix, perf and breaking changes: the number of the issue in the title. A feat or perf needs the label
     `accepted` on it (CONTRIBUTING.md). A small docs, test, ci, build, chore, refactor, or revert change without an
     issue: delete this line. -->

## What and why

<!-- What changes, and why this way. One topic per pull request. -->

Change type: <!-- exactly one word: bugfix | protocol | security | dependency | none (skill research-before-building) -->

## Sources

<!-- Required for protocol, security, and dependency changes; `n/a` for none. One bullet per specification, standard,
     official documentation page, or advisory the change relies on: link and what it settles. No notes on other
     products. Then one line: Checked: <client and version, or tool> on <date> -->

## Security

<!-- Does this add attack surface, a dependency, a setting, or change a default? Write `none` if not. A changed default
     needs an accepted issue and a record in docs/decisions/. -->

## Checks

- [ ] `just ready` is green (or, while the recipes do not exist yet: the checks named in the issue)
- [ ] a bug fix has a test that fails without it; no test or gate was weakened
- [ ] affected docs (`README.md`, concept documents, screens, config reference, `api/openapi.yaml`) are updated
- [ ] no new dependency, or it has an accepted issue, a hash pin, a license entry, and a decision record
- [ ] tested on: <!-- Linux | macOS | Windows; say which you could not test -->

```text
<last lines of `just ready`>
```

## AI use

<!-- Exactly one line `AI use:` below. Write `AI use: none`, or `AI use: <agent and model, what it did>`. With tools,
     include one line `Assisted-by: <agent>:<model>` per agent; the squash merge keeps this text, not the commits'
     trailers. With `none`, no `Assisted-by:` line. Provenance, not a judgment. -->

AI use:

By opening this pull request I take responsibility for this change (verified by the required checks and tests), confirm
that I may contribute it under the MIT license of this repository, and confirm that it reproduces no third-party code
that I cannot license that way (GitHub Terms of Service, section D.6: inbound = outbound;
[CONTRIBUTING.md](../CONTRIBUTING.md#rights-and-dependencies)).
