---
name: writing-style
description: Write or edit any text in mirror in plain US English without AI slop - docs, README, concept documents, decision records, screen text, error messages, code comments, issues, pull request text, commit messages, release notes. Use before you write or change prose in this repository, and before you open a pull request or an issue.
---

The rules are in `docs/contribute/style.md`. Read that page before you write; this skill is the order of work, not a
copy of the rules. The rules are the same for every author and every coding agent.

## 1. Before you write

1. Read `docs/contribute/style.md` from start to end. It is about 120 lines.
2. Find the page the text belongs on. One fact lives on one page; other pages link to it.
3. For a decision, use `docs/decisions/` ("Decision: X, because Y"). For a claim about a protocol, a client, or an
   attack, link the primary source (skill `research-before-building`). Do not name or compare other products.

## 2. While you write

- Start with what the reader does: a command, a table, a choice. No introduction.
- One fact per sentence. Cut every sentence the reader can act without.
- Use numbers, not adjectives. Use the same word for the same thing on every page.
- An error message says what happened, why, and what to do, in that order, and never shows a secret.
- Describe what exists now. Mark planned things "planned".

## 3. Before you commit

1. Read the text against the table "Avoiding AI-generated prose" in the style page, row by row.
2. Run `just lint`. The gates `ascii`, `english`, `prose`, and `links` find em dashes and other non-ASCII characters,
   German text, marketing words, filler phrases, UK spellings, a space before `%`, and dead links.
3. A gate finding is fixed in the text. Do not put a word in backticks or quotes to get past the gate; that is for
   naming a word, as the style page does.
4. What no gate finds is still a rule: contrast cliches, trailing participle clauses, decorative bolding, prose that
   repeats a table, a list of features with no reason.

Pull request text follows the template in `.github/PULL_REQUEST_TEMPLATE.md`; commit messages follow
`CONTRIBUTING.md`.
