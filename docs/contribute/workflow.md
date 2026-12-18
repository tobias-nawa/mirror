# Workflow

How work moves from an issue to `main`. The rules behind it are in [AGENTS.md](../../AGENTS.md) and
[CONTRIBUTING.md](../../CONTRIBUTING.md).

## Steps

| Step | What happens |
|---|---|
| 1. Issue | Open an issue with the fitting form: Bug, Package type, or Feature or change. The maintainer adds the label `accepted`. |
| 2. Branch | Create one branch per issue from the current `main`. |
| 3. Change | One topic, with the tests and docs that belong to it. |
| 4. Check | Run `just ready` in the worktree. |
| 5. Pull request | Push the branch and fill in the [template](../../.github/PULL_REQUEST_TEMPLATE.md). |
| 6. Review | The maintainer reviews. Answer comments with commits on the same branch. |
| 7. Merge | The maintainer or the coordinator session squash-merges. The branch is deleted. |

## Issue first

- `feat` and `perf` need an issue with the label `accepted` before you write code. Undiscussed work may be closed.
- A clear bug fix needs an issue labeled `bug`, or `Fixes #n` in the pull request text.
- Docs, typos, and broken links can go straight to a pull request.
- Take an issue labeled `help-wanted` only after you say so in the issue.
- A second problem found while working gets its own issue, not a place in the current pull request.
- A vulnerability is never an issue. Use the private reporting described in [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Branch names

A branch is named `type/short-slug`, in lower case with hyphens.

| Prefix | Use |
|---|---|
| `feat/` | new behavior |
| `fix/` | bug fix |
| `docs/` | documentation only |
| `ci/` | workflows and gates |
| `build/` | build files and the `justfile` |

Example: `fix/policy-missing-publish-time`.

## One topic per pull request

Each pull request adds one standalone, usable benefit: a feature, a fix, a test, a tool, a concept document, or a
complete building block with a stable interface. Do not mix a refactor with a fix. A reviewer must be able to say in
one sentence what the pull request does.

## Title and commit

The pull request title becomes the commit on `main`, because pull requests are squash-merged. It is a Conventional
Commit: `type(scope)!: subject (#n)`.

- Types: `feat fix perf docs test refactor build ci chore revert`. Scopes are listed in
  [CONTRIBUTING.md](../../CONTRIBUTING.md#commits-and-pull-requests).
- Lower-case subject, no period, under 70 characters.
- `(#n)` is required for `feat`, `fix`, `perf`, and breaking changes.
- A breaking change has `!` in the title or a `BREAKING CHANGE: <what to do>` paragraph.

Example: `docs: add the workflow and style guides (#1)`.

Commits on the branch can be small and rough, since the squash replaces them. Commits that a tool wrote or shaped end
with `Assisted-by: <agent>:<model>`.

## The pull request text

The template has these sections. Fill in each one; write `none` or `n/a` where it does not apply.

| Section | Content |
|---|---|
| `Closes #n` | The issue this pull request finishes. Delete the line for a small change without an issue. |
| What and why | What changes and why this way. Then `Change type:` with one word: `bugfix`, `protocol`, `security`, `dependency`, or `none`. |
| Prior art | Required for protocol, security, and dependency changes. See the skill `research-before-building`. |
| Security | New attack surface, dependency, setting, or changed default. A changed default needs an accepted issue and a record in `docs/decisions/`. |
| Checks | The checklist, the platforms you tested on, and the last lines of `just ready`. |
| AI use | One line: `AI use: none` or `AI use: <agent and model, what it did>`, plus one `Assisted-by:` line per agent. |

The squash merge keeps this text, so write it as the permanent record of the change.

## Before you push

Run `just ready` (formatting, `go vet`, and tests) and fix what it reports. Never weaken a test or a gate to make it
pass. Update the docs the change affects in the same pull request. Scratch files stay in `work/tmp/`.

## Merge

- The maintainer or the coordinator session merges with a squash, one pull request at a time. The next branch is
  rebased onto `main` after each merge.
- Nobody merges with admin rights or force-pushes `main`.
- The branch is deleted when the pull request merges.
- Changes to agent instruction files, `.github/`, and `tools/gates/` go in pull requests the maintainer asked for.

How several agent sessions share this work: [coordination](../maintain/coordination.md).

## Current state

The repository is in the planning phase. Some of the process above is enforced by hand until the work in the
milestone `phase-0-foundation` lands.

- Continuous integration checks are not set up yet (issues #5 and #8). Today `just ready` on your machine is the only
  check, so run it every time.
- Branch protection on `main` is not set up yet (issue #6). The squash-merge and review rules above are followed by
  convention until then.
- The gates named in `AGENTS.md` (file size, link checks, commit trailers, and others) are planned. Follow their rules
  by hand.
