# Writing style

Rules for every text in this repository: docs, README, screens, code comments, error messages, issues, pull requests,
commits, and release notes. Readers give a text a few seconds. Write for that.

## The rules

1. Action first. The first lines are what the reader does: a command, a table, a choice.
2. One fact per sentence, one to three sentences per paragraph.
3. Give a reason only where the reader needs it to act or to avoid breaking something. Give one reason per rule, and
   give it once; link from other pages instead of repeating it.
4. Cut, do not add. If a sentence can go without the reader doing anything wrong, it goes.
5. Use numbers, not adjectives. "Holds back new versions for 3 days", not "strict".
6. Write plain US English: short words, sentence-case headings, US spelling (`color`, `license`, `behavior`), no space
   before `%` (`91.1%`).
7. Describe how the project works now. Do not narrate removed behavior ("X is no longer Y"); history belongs in git.
   Do not describe planned things as if they exist; mark them "planned". Describe a feature directly, not as
   "like <other product>", and do not compare mirror with other products.
8. Lines wrap at 120 characters. Headings and table rows may run longer when wrapping would break them.
9. ASCII only in docs and code: no em dashes, curly quotes, arrows, or emoji. Write `->` or words, not symbols. The
   only exception is a test that needs non-ASCII input, which builds it from escapes.
10. Name things the same way everywhere. Use lowercase `mirror` for the product and the command.
11. Use the words a user knows. Names of internal packages and abbreviations stay out of screens and user docs.
    Tables of the same kind have the same columns.

## Pages

| Part | Rule |
|---|---|
| Title line | one sentence that says what the page is for |
| Start | the command or table, no introduction ("This page describes ...") |
| Facts | tables and lists over paragraphs; commands in code blocks |
| Details | on their own page, linked once |
| README | title, one sentence, install commands, a few usage commands, short tables, links; under 100 lines |
| Research notes, plans, comparisons with other products | not in the repository ([AGENTS.md](../../AGENTS.md#what-goes-into-the-repository)) |
| Sources | a link to the specification or official documentation next to the claim it supports |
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
- Put a label only where rows differ. A word that is the same on every row is noise. `[x]` already marks a choice:
  no "recommended" on every row.
- Calm and direct: no marketing words, no exclamation marks.
- No "source:" or "basis:" prefix on a screen. The source of a value (`default`, `global`, `file mirror.toml:14`) shows
  as a bare label on detail pages and in forms, never in lists.
- Explanations of terms go on a help page, not on the main screen.
- No hints, nags, or status the user did not ask for. A running job or an update gets one line.
- Use short keywords, never a cut-off sentence: "blocked: too new, age 2 d 6 h, cooldown 3 d".
- Write the English text first. Every other language follows the next section.

## Screen text in every language

The web UIs and the terminal UI exist in English and German
([decision 0028](../decisions/0028-web-ui-languages.md)); how the text is stored and chosen is in
[the languages concept](../concepts/13-languages.md). The rules for screen text above hold in every language, and these
too:

- Short labels. A label is a keyword or a short noun phrase in every language. When the translation does not fit the
  space of the English text, find a shorter word; never cut it off. The terminal UI is checked at 80 columns in every
  language.
- The term a native reader expects in software. Use the word that operating systems and common software in that
  language use for the same thing, not the first word of a dictionary.
- No word-for-word translation. Translate the meaning of the whole text, in the word order of the language, and move
  the placeholders where they belong. Never build a sentence from two keys: word order and grammar differ.
- One word for one thing. A term of [the overview](../concepts/01-overview.md#terms) has one translation per
  language, on every screen. The same English word with two meanings gets two keys.
- Codes and names stay as they are: reason codes, config keys, role and scope names, commands, package names,
  versions, and paths.
- No markup in a text. A link or a code stands next to the sentence.

### Terms that stay English

A term stays English in every language when both hold: the user meets the same word in a code, a config key, or a
command, and software in other languages commonly uses the English word for it. Every other term is translated.

| Term | Where the user meets the English word |
|---|---|
| `mirror` | the product, the command `mirror`, and the config table `[mirrors.<name>]` |
| `token` | the commands `mirror token`, the scope `tokens.write`, and the config keys `auth.token_expiry` and `auth.token_max_expiry` |
| `hash` | the reason codes `hash-mismatch` and `hash-missing`, next to the name of the algorithm (`sha256`) |
| `cooldown` | the config key `policy.cooldown` and the reason code `cooldown-active` |
| `upstream` | the config keys `mirrors.<name>.upstream`, `mirrors.<name>.upstream_private_host`, and the others that start with it |
| Names of package types and protocols: `npm`, `PyPI`, `Go`, `Cargo`, `Maven`, `NuGet`, `OCI`, `TLS`, `OIDC`, `HTTPS` | proper names, written as their projects write them |

### The product and a configured mirror

The word has two meanings, and each language keeps them apart the same way on every screen:

| Meaning | English | German |
|---|---|---|
| The product and the command | `mirror`, always lower case, also at the start of a label | `mirror`, always lower case |
| One mirror an admin configured | a mirror, `Mirrors` as a label: "the mirror npm-main" | ein Mirror, plural Mirrors, a German noun: "Mirror npm-main" |

### German

- No form of address where a keyword is enough. Where a sentence needs one, use the formal `Sie`.
- A button or a menu entry is the infinitive of the verb (`Speichern`), as German software writes it.
- Write the umlauts and the sharp s. Never replace them with two ASCII letters.
- An English term is a German noun: capitalized (`Token`, `Hash`, `Cooldown`, `Upstream`), and joined to a German
  word with a hyphen so the English part stays readable. The product name stays lower case: `mirror`.
- Use the term of the table below for each term of [the overview](../concepts/01-overview.md#terms). A new term on a
  screen adds its row in the pull request that adds the text. This page is ASCII like every Markdown file, so it
  writes an umlaut as an HTML entity, such as `&auml;`, which the page shows as the letter. Letters outside ASCII
  belong only in the `<target>` lines of a translation file
  ([the languages concept](../concepts/13-languages.md#characters-outside-ascii)).

| English | German |
|---|---|
| mirror (the product) | mirror |
| a mirror (configured) | Mirror, plural Mirrors |
| package, package type | Paket, Pakettyp |
| version, file | Version, Datei |
| upstream | Upstream |
| metadata | Metadaten |
| publish time, published | Ver&ouml;ffentlichungszeit, ver&ouml;ffentlicht |
| policy | Richtlinie |
| cooldown | Cooldown |
| decision | Entscheidung |
| served, blocked (`status.serve`, `status.block`) | ausgeliefert, gesperrt |
| block (button) | Sperren |
| reason, reason code | Grund, Code |
| allow entry, deny entry | Zulassung, Sperre |
| release of a version reported as malware, release (button) | Freigabe, Freigeben |
| exemption, exemption request | Ausnahme, Ausnahmeantrag |
| feed | Feed |
| quarantine | Quarant&auml;ne |
| private namespace | privater Namensraum |
| hash, hash record | Hash, Hash-Eintrag |
| cache, pin, eviction | Cache, Anheften, Verdr&auml;ngung |
| storage | Speicher |
| dashboard | &Uuml;bersicht |
| user, role | Benutzer, Rolle |
| session | Sitzung |
| password | Passwort |
| log in, log out | Anmelden, Abmelden |
| token, pull token, API token | Token, Pull-Token, API-Token |
| setup code | Einrichtungscode |
| client setup | Client-Einrichtung |
| setting | Einstellung |
| security | Sicherheit |
| audit log | Audit-Log |
| alert | Alarm |
| dry run | Probelauf |
| language; the menu entry that follows the browser (`browser`) | Sprache; `Browser` |
| save, cancel | Speichern, Abbrechen |
- Numbers, dates, and sizes come from placeholders, with the decimal comma that the code sets. A translator writes no
  number into a text.

## Avoiding AI-generated prose

Unedited LLM prose makes developers distrust a text. Check every doc, comment, issue, and pull request against this
table before you commit. The rules are the same for every author and every coding agent.

| Pattern to remove | Fix |
|---|---|
| Em dashes in prose | Split into two sentences, or use a comma or parentheses |
| Formulaic openers ("In today's ...", "Welcome to ...", "No single X fits ...") | Start with what the thing does |
| Contrast cliches ("It's not just X, it's Y", "Not X, but Y") | State the plain fact |
| Trailing participle clauses ("..., ensuring ...", "..., enabling ...") | End the sentence, or cut the tail |
| Anaphoric lists ("No X, no Y, no Z.") | One plain clause |
| Hype words (`robust`, `seamless`, `powerful`, `comprehensive`, `crucial`, `key`, `flagship`, `best overall`, `leverage`, `delve`, `showcase`, `boasts`) | A measured number, or delete |
| Filler (`ensure`, `enables`, `serves as`, `allows you to`, `it is worth noting`, `note that`, `simply`, `just`, `in order to`, `moreover`, `furthermore`, `overall`, `in short`) | Use `is`, `has`, `does`, `can`, or delete |
| Emoji bullets | Plain bullets or a table |
| Decorative bolding | Bold only a real warning or a table header |
| A table and then prose that repeats it | Say it once, in the table |
| Mixed UK and US spelling (`colour`, `licence`, `behaviour`) or a space before `%` | US English and `91.1%`, except in literal flags and file names |
| A feature list with no reason | One or two sentences with the concrete constraint |

The gate `prose` finds the hype words and filler phrases that have no second meaning, UK spellings, and a space before
`%` in every Markdown file (`go run ./tools/gates prose`). It skips text in backticks and in double quotes, so a page
can still name a word. The gates `ascii` and `english` find em dashes, emoji, and German text. The other rows need a
reader.

## Pull requests, commits, release notes

- Title: a Conventional Commit that says the change in at most 70 characters, not counting the issue reference
  ([CONTRIBUTING.md](../../CONTRIBUTING.md#commits-and-pull-requests)). The check `pr-title` counts; titles with the scope `deps` are exempt.
- Body: what changed and the result, as a short list. Numbers with their source. No story of how it was found.
- Release notes: what a user notices, one line per change.

## Examples

| Before | After |
|---|---|
| "A robust, seamless cooldown that ensures new packages are safely held back." | "Holds back a new version for 3 days." |
| "Error: something went wrong." | "Cannot read the config file: line 4 has an unknown key `cooldwon`. Fix the key and start again." |
| "Note that you should simply run `just ready` in order to verify." | "Run `just ready`." |
| "[x] npm  recommended  cooldown: 3 days  source: default" | "[x] npm  3 days" |
| "A cooldown like the one in <other product>." | "Holds back a new version for 3 days." |
