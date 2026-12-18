---
name: agent-files
description: Author, review, or update AGENTS.md files and Agent Skills (tools/agent_files/) within mirror's context budgets and cross-agent sync rules. Use before creating or editing any AGENTS.md, CLAUDE.md, GEMINI.md, or SKILL.md.
---

Read `AGENTS.md` before changing any agent instruction file or skill. Agent instruction files are maintainer-owned
(`.github/CODEOWNERS`); outside contributors describe requested changes in an issue instead.

This repository is set up for every coding agent, not for one product. `AGENTS.md` is the single source. Nothing that
only one agent can read may hold a rule the others need.

## 1. Byte-size budgets

| Scope | Hard cap | Why |
|---|---|---|
| Root `AGENTS.md` | `<= 16 KiB` (aim `<= 12 KiB`, about 150 lines) | stays below rule-file limits of several agents |
| Root plus any nested `AGENTS.md` chain | `<= 28 KiB` | stays below the 32 KiB combined limit at which some agents cut off silently |
| Any skill (`tools/agent_files/*.md`) | `<= 12 KiB` (aim `<= 8 KiB`) | prevents context bloat when loaded on demand |

Check with `wc -c AGENTS.md tools/agent_files/*.md` until the gate exists.

## 2. Acid test and progressive disclosure

Long instruction files cost context without improving results, and stale instructions override live code.

- **Include only what passes all three checks:** needed in most sessions, not discoverable from reading the code, and
  not already enforced by a gate.
- **Use progressive disclosure:** keep root `AGENTS.md` as a short contract and router. Put long tables, checklists, and
  templates in `docs/` and link them.
- **Keep volatile facts out:** no version numbers, issue lists, or fast-moving file lists in instruction files.
- **Never describe what does not exist as if it did.** Mark planned tools as planned, and remove the mark in the pull
  request that adds them.
- **Write direct imperatives,** and preserve the clause that live code and gates win over stale text.

## 3. Cross-agent sync and stub rules

- **Single source of truth:** author every skill in `tools/agent_files/<name>.md` with YAML frontmatter (`name` and a
  trigger-rich `description`). Copy it byte for byte to `.agents/skills/<name>/SKILL.md`,
  `.claude/skills/<name>/SKILL.md`, and `.github/skills/<name>/SKILL.md`. Never hand-edit a copy, and never use
  symlinks (git checks them out as text files on Windows).
- **Pointer files stay one line:** root `CLAUDE.md` and `GEMINI.md` contain only `@AGENTS.md`. A nested `AGENTS.md`
  gets a one-line `CLAUDE.md` next to it. `.aider.conf.yml` loads `AGENTS.md` read-only.
- **No shadowing stubs:** do not add `.github/copilot-instructions.md`, `.cursor/rules`, or similar pointer files;
  those agents read `AGENTS.md` natively and a stub can shadow it.
- **Keep links and anchors valid,** and keep the skill list at the end of root `AGENTS.md` in sync with
  `tools/agent_files/`.

## 4. Verification before committing

1. Copies are identical: `cmp tools/agent_files/<name>.md <dir>/skills/<name>/SKILL.md` prints nothing for each of
   `.agents`, `.claude`, and `.github`.
2. Sizes are within the budgets above.
3. `grep -nP '[^\x00-\x7F]' AGENTS.md tools/agent_files/*.md` prints nothing (no hidden or non-ASCII characters).
4. Plain US English, no em dashes, no AI slop.
5. Commits end with `Assisted-by: <agent>:<model>` and nothing else about the tool.

Edit `tools/agent_files/agent-files.md`, never the copies under `.agents/skills/`, `.claude/skills/`, and
`.github/skills/`.
