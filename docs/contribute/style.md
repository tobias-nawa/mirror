# Writing style

Rules for every text in this repository: docs, README, screens, code comments, error messages, issues, pull requests,
commits, and release notes. Readers give a text a few seconds. Write for that.

## The rules

1. Action first. The first lines are what the reader does: a command, a table, a choice.
2. One fact per sentence, one to three sentences per paragraph.
3. Give a reason only where the reader needs it to act or to avoid breaking something. Give it once; link from other
   pages instead of repeating it.
4. Cut, do not add. If a sentence can go without the reader doing anything wrong, it goes.
5. Use numbers, not adjectives. "Holds back new versions for 3 days", not "strict".
6. Write plain US English: short words, sentence-case headings, US spelling (`color`, `license`, `behavior`), no space
   before `%` (`91.1%`).
7. Describe how the project works now. Do not narrate removed behavior ("X is no longer Y"); history belongs in git.
   Do not describe planned things as if they exist; mark them "planned".
8. Lines wrap at 120 characters. Headings and table rows may run longer when wrapping would break them.
9. ASCII only in docs and code: no em dashes, curly quotes, arrows, or emoji. Write `->` or words, not symbols. The
   only exception is a test that needs non-ASCII input, which builds it from escapes.
10. Name things the same way everywhere. Use lowercase `mirror` for the product and the command.

## Pages

| Part | Rule |
|---|---|
| Title line | one sentence that says what the page is for |
| Start | the command or table, no introduction ("This page describes ...") |
| Facts | tables and lists over paragraphs; commands in code blocks |
| Details | on their own page, linked once |
| Decisions | in `docs/decisions/` as "Decision: X, because Y", not in user docs |
| Anchors | keep every heading that another file links to |

## Comments in code

A comment explains why, not what: the constraint, the specification, or the incident behind the line. Cite the source
for a magic number. Use `TODO(#n)` with an issue number and nothing else. No banners, no commented-out code.

## Error messages and screen text

An error message says what happened, why, and what to do. Put the three parts in that order, in one or two sentences.

| Part | Example |
|---|---|
| What happened | `blocked npm package left-pad 1.3.0` |
| Why | `it was published 2 days ago and the cooldown is 3 days` |
| What to do | `retry after 2026-01-09, or ask an admin to release it` |

- Name the thing (package, version, file, setting) and the value that failed.
- Never include a secret, a token, a hostname the reader did not give, or a raw upstream response.
- Do not blame the reader and do not apologize. Do not write "Something went wrong" or "Oops".
- Failing closed is the rule, so a block message states the reason and never offers to skip the check.

Text on a screen follows the same rules and a few more:

- Show what the user decides or acts on. Nothing else.
- Put a label only where rows differ. A word that is the same on every row is noise.
- Explanations of terms go on a help page, not on the main screen.
- No hints, nags, or status the user did not ask for. A running job or an update gets one line.
- Use short keywords, never a cut-off sentence: "blocked: too new, 2 of 3 days".
- Screens are English only.

## Avoiding AI-generated prose

Unedited LLM prose makes developers distrust a text. Check every doc, comment, issue, and pull request against this
table before you commit.

| Pattern to remove | Fix |
|---|---|
| Em dashes in prose | Split into two sentences, or use a comma or parentheses |
| Formulaic openers ("In today's ...", "Welcome to ...", "No single X fits ...") | Start with what the thing does |
| Contrast cliches ("It's not just X, it's Y", "Not X, but Y") | State the plain fact |
| Trailing participle clauses ("..., ensuring ...", "..., enabling ...") | End the sentence, or cut the tail |
| Anaphoric lists ("No X, no Y, no Z.") | One plain clause |
| Hype adjectives (`robust`, `seamless`, `powerful`, `comprehensive`, `crucial`, `key`, `leverage`, `delve`) | A measured number, or delete |
| Filler (`ensure`, `enables`, `serves as`, `allows you to`, `note that`, `simply`, `in order to`, `moreover`, `overall`) | Use `is`, `has`, `does`, `can`, or delete |
| Emoji bullets | Plain bullets or a table |
| Decorative bolding | Bold only a real warning or a table header |
| A table and then prose that repeats it | Say it once, in the table |
| Mixed UK and US spelling | US English, except in literal flags and file names |
| A feature list with no reason | One or two sentences with the concrete constraint |

## Pull requests, commits, release notes

- Title: a Conventional Commit ([CONTRIBUTING.md](../../CONTRIBUTING.md#commits-and-pull-requests)).
- Body: what changed and the result, as a short list. No story of how it was found.
- Release notes: what a user notices, one line per change.

## Examples

| Before | After |
|---|---|
| "A robust, seamless cooldown that ensures new packages are safely held back." | "Holds back a new version for 3 days." |
| "Error: something went wrong." | "Cannot read the config file: line 4 has an unknown key `cooldwon`. Fix the key and start again." |
| "Note that you should simply run `just ready` in order to verify." | "Run `just ready`." |
