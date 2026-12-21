# Languages of the web UIs

How the two web UIs and the terminal UI show their text in English and German, and the checks that keep the
translations complete. The package `internal/i18n` reads the files and picks the language, and the two web UIs use it;
the terminal UI is planned. The terms are those of `docs/concepts/01-overview.md`.

The base is [decision 0028](../decisions/0028-web-ui-languages.md): one
[XLIFF 2.0](https://docs.oasis-open.org/xliff/xliff-core/v2.0/xliff-core-v2.0.html) file per language, inside the
binary, read at start. [Decision 0035](../decisions/0035-terminal-ui-with-own-code.md) adds the terminal UI,
[decision 0067](../decisions/0067-language-choice-in-the-user-record.md) keeps a user's choice, and
[decision 0068](../decisions/0068-each-language-is-a-row-of-code.md) makes each language a row of code. Where this page
asks for more than the code does, it says so in [What the code does](#what-the-code-does).

## The files

| File | Content |
|---|---|
| `internal/i18n/text/en.xlf` | the English source: every unit with a `<source>` and no `<target>`; `<xliff>` has `srcLang="en"` and no `trgLang` |
| `internal/i18n/text/<tag>.xlf` | one file per other language, today `de.xlf`: `trgLang="<tag>"`, every unit of the source file with the same `<source>` and a `<target>` |

- `internal/i18n` owns the files ([architecture](06-architecture.md#packages)), embeds the folder `text/` with
  [`embed`](https://pkg.go.dev/embed), and exports `LoadEmbedded(report)`, which calls `Load` on it. `mirror serve`
  and the terminal UI call `LoadEmbedded` at start; the terminal UI is planned (issue #111). The tests of
  `internal/i18n` load `internal/i18n/testdata/` through `Load`.
- The folder holds `*.xlf` files only, at most one per language. The file name is the language tag of
  [BCP 47](https://www.rfc-editor.org/info/bcp47) ([RFC 5646](https://www.rfc-editor.org/rfc/rfc5646)) in lower case,
  the same as `trgLang`.
- A file holds one `<file>` and the units. `Load` reads a subset of XLIFF 2.0 and refuses every element and attribute
  outside it:

| Element | Attributes `Load` accepts |
|---|---|
| `<xliff>` | `xmlns` (the XLIFF 2.0 namespace), `version` (`2.0`), `srcLang` (`en`), `trgLang` (a known tag, target files only) |
| `<file>` | `id` |
| `<unit>` | `id`, the key |
| `<segment>`, one per unit | `id`; `state` with `initial`, `translated`, `reviewed`, or `final`, which translation tools write |
| `<source>`, `<target>` | `xml:lang`, equal to `srcLang` or `trgLang` |
| `<ph>`, empty | `id`, the placeholder name |

- The files are written as UTF-8 characters. A character reference is used only where XML needs one (`&lt;`,
  `&amp;`), so a reviewer reads every letter.

A unit of the source file:

```xml
<unit id="reason.cooldown-active">
  <segment>
    <source>too new, age <ph id="age"/>, cooldown <ph id="cooldown"/></source>
  </segment>
</unit>
```

The text holds no unit. `age` and `cooldown` are durations that the caller renders in the short form
([Dates, times, numbers, and sizes](#dates-times-numbers-and-sizes)), so one text gives
`too new, age 1 d 6 h, cooldown 3 d` and, for a cooldown of `"12h"`, `too new, age 5 h 20 min, cooldown 12 h`.
In German the target is `zu neu, Alter <ph id="age"/>, Cooldown <ph id="cooldown"/>`, which needs no case ending on
the values.

In a target file the same unit has the same `<source>` and a `<target>` after it. When the English text changes, the
pull request copies the new `<source>` into every target file and translates the `<target>` again. A target file whose
`<source>` differs from the English file stops the start, so an old translation never shows next to a new English
text.

## Keys

A unit id is the key. `Load` accepts lower case letters and digits in words joined by `.`, `-`, or `_`, at most 128
bytes, with an optional plural suffix `:one` or `:other`. Every key is unique in its file.

| Prefix | Text | Example |
|---|---|---|
| `common.` | text that more than one screen shows: navigation, buttons, column heads | `common.save`, `common.nav.packages` |
| `<screen>.` | the text of one screen, named like its file in `docs/screens/` | `login.password`, `setup-wizard.code` |
| `reason.` | the sentence for a reason code or an error code of [the policy model](04-policy-model.md#reason-codes) | `reason.cooldown-active` |
| `status.` | the status word of a decision, one key per action of the policy: `serve` and `block` | `status.block` (`blocked`) |
| `unit.` | units and durations: plurals and the short duration forms | `unit.days`, `unit.age` |

- The rest of a key names the purpose of the text, not its English words: `login.submit`, not `login.log-in-now`.
  A new English wording keeps the key.
- A key has one meaning. The same English word with two meanings gets two keys, because another language can need two
  words.
- A key is a string constant in a template or in Go code, so that a test can find every key a UI uses. The two
  exceptions are `reason.<code>` and `status.<action>`: the code and the action come from the closed lists of the
  policy model, and a test checks that every code and every action has its key. A status word on a page, such as
  `blocked`, always comes from `status.<action>`, never from a key of one screen.
- A screen document in `docs/screens/` lists the keys of its text in a table under the mockup: the English text and
  its key. The mockup itself is English.

## Values and plurals

A text takes values through placeholders, which are XLIFF `<ph id="name"/>` elements, not braces in the text.
Translation tools show a `<ph>` as a protected code that a translator can move but not edit.

| Rule | Checked by |
|---|---|
| A name is a lower case letter, then lower case letters, digits, or `_`; at most 32 bytes | `Load` |
| A text has at most 16 placeholders, each name once, and at most 4096 bytes | `Load` |
| A target has the same names as its source, in any order, so a translation can move a value where its grammar needs it | `Load` |
| Every placeholder of the text gets a value | `T` and `Plural` report a missing one and show `[name]` |

- A value is a plain string. The caller formats a number, a date, or a size for the language first
  ([Dates, times, numbers, and sizes](#dates-times-numbers-and-sizes)), then passes it.
- A text is plain text, and so is a value. `html/template` escapes both where the page puts them. A text holds no
  markup: a link or a code stands next to a sentence, not inside it.
- Values from outside mirror, such as a package name or a reason that a user typed, go into a placeholder unchanged.
  Text that a user typed, and every name and version in an audit log entry, passed `safetext`: it refuses a control
  or format character, which includes the bidi controls, and a request whose audit log entry cannot be written is
  refused ([architecture](06-architecture.md#packages)). A name or version that comes only from package metadata,
  such as a version in the version list of a package, passed the character rules of the adapter of its package type
  instead.
- On a web page the template function escapes the text and each value on its own, and puts every value from outside
  mirror, whichever check it passed, in a
  [`<bdi>` element](https://html.spec.whatwg.org/multipage/text-level-semantics.html#the-bdi-element), so a letter
  written right to left, which `safetext` allows, cannot reorder the text around it. The terminal UI removes control
  sequences from such values before it draws ([decision 0035](../decisions/0035-terminal-ui-with-own-code.md)).

A text with a count is a plural key: two units, `files:one` and `files:other`. `Plural(lang, "files", n, args)` picks
the form and puts `n` into the placeholder `count`, which no other argument may set. The form follows the
[CLDR plural rules](https://www.unicode.org/cldr/charts/latest/supplemental/language_plural_rules.html): English and
German both use `one` for 1 and `-1` and `other` for every other whole number. The source file has both forms of every
plural key, and a target file translates both or neither.

## How the language is chosen

| Order | Source | Applies to |
|---|---|---|
| 1 | the field `language` of the user record ([a user's choice](#a-users-choice)) | every page after the login, on both web UIs |
| 2 | the browser header `Accept-Language` | the login page, the setup wizard, and a user whose field is `browser` |
| 3 | English | no header, no known language in it, or a broken header |

`Match` reads the header as [RFC 9110, section 12.5.4](https://www.rfc-editor.org/rfc/rfc9110#section-12.5.4)
defines it, with the language ranges of [RFC 4647](https://www.rfc-editor.org/rfc/rfc4647):

- The entry with the highest weight (`q`) that names a known language wins. On equal weights the earlier entry wins.
  `fr, de;q=0.5` gives German: French is not known.
- A regional range falls back to its primary language: `de-AT` and `de-CH-1996` give German. `*` gives English.
  An entry with `q=0` is skipped.
- The header is hostile input. A header longer than 1024 bytes, with more than 32 entries, or with an entry that
  breaks the grammar is ignored as a whole, and the page is English. A weight is read in thousandths, with no floating
  point.

Every page states its language:

- `<html lang="en">` or `<html lang="de">`, from `Tag.String`, so that screen readers and spell checkers use the right
  language
  ([HTML, the lang attribute](https://html.spec.whatwg.org/multipage/dom.html#the-lang-and-xml:lang-attributes)).
- The header `Content-Language` with the same tag
  ([RFC 9110, section 8.5](https://www.rfc-editor.org/rfc/rfc9110#section-8.5)).
- `Vary: Accept-Language` on a page whose language came from the header
  ([RFC 9110, section 12.5.5](https://www.rfc-editor.org/rfc/rfc9110#section-12.5.5)).

The terminal UI takes its language from the environment of the operator and from a command line option
([host operation](11-host-operation.md#language)).

### A user's choice

The choice is kept in the user record, in the agreed state
([decision 0067](../decisions/0067-language-choice-in-the-user-record.md)).

- The column is `language TEXT REFERENCES user_languages (tag)`, added by the migration `0012_user_language.sql`.
  `NULL` means `browser`, the default. The table `user_languages` holds one row per language, `en` and `de`, and works
  like `audit_kinds`: a row is inserted once and never changed or deleted. A new language is one `INSERT` in a new
  migration, with no rebuild of the user table.
- The operation accepts exactly `browser`, `en`, and `de`: lower case, no region subtag such as `de-AT`. It stores
  `browser` as `NULL`.
- A user sets it in the menu under the user name on either web UI ([the frame of every screen](../screens/README.md)).
  It applies to the pages of both web UIs, on every browser where the user logs in.
- The menu shows first the entry that follows the browser, in the UI language (`browser`, German `Browser`, key
  `common.menu.language-browser`), then each language by its own name, in every UI language: `English`, `Deutsch`.
  A reader who cannot read the current language still finds their own.
- It belongs to the user's own account, like the password: it needs no permission, and no user sets it for another
  user ([roles and permissions](05-roles-and-auth.md#roles-and-permissions)). It is not a setting, so the user web UI
  may change it.
- The operation is one operation of `service/user`, called by `userweb` and `adminweb`. It writes one command of the
  agreed state with the audit log entry `user.language`, which holds the old and the new value. The kind
  `user.language` is added to the closed list of audit log kinds by the same migration.
- mirror sets no cookie for the language. The only cookies are those of
  [roles and authentication](05-roles-and-auth.md#sessions).

The form in the menu sends:

| Part | Value |
|---|---|
| Request | `POST /account/language` on the port of the page, with the session cookie of that port and the checks of [roles and authentication](05-roles-and-auth.md#sessions) against requests from other sites |
| Fields | `language`: `browser`, `en`, or `de`; `back`: the path of the page the form is on |
| Success | `303 See Other` to `back`, in the new language. `back` is a local path: its first byte is `/`; its second byte, if any, is neither `/` nor `\`; it has no `\` anywhere, no byte below 0x20 and no 0x7F; it has at most 512 bytes. A nested path such as `/packages/npm-main/next` passes. Any other value leads to the start page of that web UI, `/` |
| Unknown value | `400`, a page with `! not saved: unknown language. Choose one from the menu.` (key `common.language-unknown`) and a link back to `back` (key `common.back`); nothing is written |
| Write failed | `503`, a page with `! not saved: audit-unavailable` (key `common.not-saved`) and the link back: the audit log entry is in the transaction of the change, so a write that failed wrote no entry; nothing is written. With a cluster the code `no-quorum` comes too (planned) |
| No session | the login page, as for every route after the login |

The stored value is read with `ParseTag`. A value it does not accept counts as `browser`, and the page follows the
header. The foreign key keeps such a value out of the database, and a binary older than its database does not start
([decision 0030](../decisions/0030-migrations-at-start-after-a-backup.md)), so this read is defense in depth.

## What is not translated

| Text | Stays English, because |
|---|---|
| Output of commands, and their help | scripts parse it and people search for it ([decision 0028](../decisions/0028-web-ui-languages.md)) |
| Log lines | an operator searches logs and pastes them into issues |
| Errors of the user API and the admin API | scripts read them; the code and the English text are fixed |
| Messages to package clients | the client prints them into a build log, which people search and paste ([what the client sees](04-policy-model.md#what-the-client-sees)) |
| Reason codes and error codes | they are identifiers, the same in the audit log, the APIs, and the pages |
| Config keys, role and scope names, commands, values such as `mirror-ca` | a user types them into a file or a terminal |
| Names and data: packages, versions, mirrors, users, tokens, paths, hashes, URLs, and text that a user typed | they are data, shown as stored |

A page that shows a reason code shows the code and the translated sentence of `reason.<code>`. The code links the page
to the client message, the audit log, and the API, which all carry the same code. The status word `blocked` comes from
`status.block`. An English row of a package list:

```text
  left-pad  1.3.0   blocked  cooldown-active
                             too new, age 2 d 6 h, cooldown 3 d
```

## Checks

The files are inside the binary, so a test that loads the embedded folder finds every error of `Load` before a
release. `Load` at start is the last guard: a binary with a broken file does not start.

| Error | Found by | Result |
|---|---|---|
| A file that is not well-formed XML, or holds an element or attribute outside the subset, a comment or processing instruction inside a text, a DOCTYPE, or text outside `<source>` and `<target>` | `Load` | the start stops; the error names the file and the unit |
| A file over 1 MiB, more than 5000 units, an empty text | `Load` | the start stops |
| `version` other than `2.0`, `srcLang` other than `en`, an unknown `trgLang`, a `<target>` in a file without `trgLang` | `Load` | the start stops |
| An invalid key, a key used twice, a key that is plain and plural at once, a plural with one form or a form other than `one` and `other` | `Load` | the start stops |
| An invisible character in a text: a Unicode format character (bidi controls, zero-width characters) or a control character other than tab and line feed | `Load` | the start stops. These characters can hide or reorder text for a reviewer. |
| No English source file, two of them, two files for one language, a file that is not `*.xlf`, a folder | `Load` | the start stops |
| A unit of a target file that is not in the source, or whose `<source>` differs from it | `Load` | the start stops |
| Placeholders of a target that differ from its source | `Load` | the start stops |
| One plural form translated and the other not | `Load` | the start stops |
| A key without a translation in a language | a test with `Missing` | the test fails. At run time the English text shows. |
| A key that no UI uses | `internal/web_text_test.go` compares `Keys` with the keys that the templates and the Go code of the web UIs use | the test fails |
| A key that the UI uses and the source file lacks, a plural key called with `T` or a plain key with `Plural`, a missing value | `T` and `Plural`, through the report function of `Load` | a test fails. In production the error is logged and the page shows the key in brackets, such as `[login.password]`. |
| A file name that differs from its `trgLang` | planned | |

Missing translations fail a test, so a pull request that adds an English text adds its translation in every language.

## Dates, times, numbers, and sizes

One form per language, built with the standard library (`time.Time.Format`, `strconv`) and a few lines of mirror code.
mirror uses no locale database: the CLDR data comes with a module outside the standard library, and
[decision 0001](../decisions/0001-go-static-binary-few-dependencies.md) keeps it out. The forms are a table in
`internal/i18n`, one row per language (planned,
[decision 0068](../decisions/0068-each-language-is-a-row-of-code.md)).

| Value | English | German | Go layout or rule |
|---|---|---|---|
| Date | `2026-12-18` | the same | `2006-01-02` |
| Time | `21:05`, 24 hours | the same | `15:04` |
| Time in the audit log and on detail pages | `21:05:07` | the same | `15:04:05` |
| Time zone | `UTC` after the time: `2026-12-18 21:05 UTC` | the same | `time.Time.UTC` |
| Whole number | `12,345` | `12.345` | `strconv.FormatInt`, then a group mark every three digits from 1,000 up |
| Decimal number | `1.5` | `1,5` | the decimal mark of the language |
| Size | `999 B`, `1.5 GB`, `15.2 GB`, `152 GB` | `1,5 GB` | powers of 1000 (`B`, `kB`, `MB`, `GB`, `TB`); one decimal digit below 100, none from 100 up; rounded half up with integers; see the rounding rule below |
| Duration of whole days, as a label | `1 day`, `3 days` | `1 Tag`, `3 Tage` | the plural key `unit.days` |
| Short duration: an age, and a duration inside a text | `3 d`, `1 d 6 h`, `12 h`, `5 h 20 min`, `45 min` | the same | the two largest units from days, hours, and minutes, rounded down; a smaller part that is 0 is left out. Keys: `unit.age` (`<days> d <hours> h`), `unit.age-d`, `unit.age-h-min`, `unit.age-h`, `unit.age-min`. `d`, `h`, and `min` are the symbols of the [SI brochure](https://www.bipm.org/en/publications/si-brochure), table 8, and the same in both languages |

- Every time on a page is UTC, in every language. The audit log, the client messages, the APIs, and the config file
  use UTC, so a time on a page names the same moment as the audit log entry of the same event, and a time copied into
  a filter or a file needs no conversion. Pages need no time zone database: Windows has none, and
  [`time/tzdata`](https://pkg.go.dev/time/tzdata) adds about 450 KB to the binary.
- The date is `2026-12-18` in every language, the form of the audit log, the client messages, and the config file. It
  reads the same in every country, sorts as text, and works when it is copied into a filter or a file.
- A measured size, such as a file or the cache, uses powers of 1000. A setting of type size
  ([types](../use/config-reference.md#types)) shows with the largest unit of the config file that divides it without
  a rest, powers of 1000 first: `"50GB"` shows as `50 GB`, `"1GiB"` as `1 GiB`.
- A size is rounded first, and the unit is picked after: the value is rounded to the digits it shows in its unit,
  and when the result reaches 1000, the next unit is used and the value is rounded again. 999,950 B is 999.95 kB,
  which shows no decimal digit, rounds to 1000 kB, and shows as `1.0 MB` (`1,0 MB` in German). 999,499 B shows as
  `999 kB`.
- A date or time on a web page sits in a
  [`<time>` element](https://html.spec.whatwg.org/multipage/text-level-semantics.html#the-time-element) whose
  `datetime` attribute holds the full time in [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) form, the same in
  every language.
- A duration that is not whole days, such as a cooldown of `"36h"` or `"12h"`, uses the short form everywhere, so a
  cooldown of 12 hours never shows as `0 days`. A text never holds the unit of a duration: `reason.cooldown-active`
  and `reason.feed-unavailable` take short durations.
- A number goes into a text through a placeholder. A translator never writes a number or a unit of a value into the
  text.
- Month and day names are not used: the standard library has them in English only.

## Screen text

The rules for screen text in every language, the terms that stay English, and the rules for German are in
[the style guide](../contribute/style.md#screen-text-in-every-language). Each new language adds its own short list
there.

## Characters outside ASCII

Today the gates `ascii` and `english` refuse every byte outside ASCII and every line that looks German, in every file.
The test file `internal/i18n/testdata/de.xlf` writes its one umlaut as a character reference. A translation file needs
its letters, so the rule changes (planned):

- Characters outside ASCII, and text in another language, are allowed only in a file
  `internal/i18n/text/<tag>.xlf` whose `trgLang` is not `en`, and there only on a line that matches
  `^\s*<target>[^<]*(<ph id="[a-z][a-z0-9_]*"/>[^<]*)*</target>$`: the whole line is one `<target>` with its
  placeholders, with nothing before it but white space and nothing after it. A `<target>` with attributes, a second
  element on the line, or a `<target>` over two lines keeps the ASCII rule.
- Keys, `<source>`, element names, and the English file stay ASCII and English.
- Invisible characters stay refused inside `<target>` too, by the gate and by `Load`.

The change touches the gates, rule 8 of `AGENTS.md`, and the writing skill, which are maintainer files. It lands in its
own pull request, together with the first translation file that is not English. Until then the rule above is planned,
and every file stays ASCII.

## Adding a language

1. Open an issue that names the language and a person who reads it and reviews its text. The maintainer accepts it.
   Every later pull request that adds an English text has to add the translation in this language, or the test on
   missing keys fails.
2. Check the language against what the code supports: the plural categories `one` and `other` with the English rule,
   and text written left to right. A language with other plural categories, such as French, which uses `one` for 0
   too, or one written right to left needs code first
   ([decision 0068](../decisions/0068-each-language-is-a-row-of-code.md)).
3. Add the language in `internal/i18n`: a `Tag`, its BCP 47 name, its own name for the language menu, its plural
   rule, and its row of formats. Add its tag to the table `user_languages` with one `INSERT` in a new migration.
4. Copy `en.xlf` to `<tag>.xlf`, add `trgLang="<tag>"`, and add a `<target>` to every unit.
5. Add a section for the language to [the style guide](../contribute/style.md#screen-text-in-every-language).
6. Update the pages that name the languages: this page and `docs/concepts/02-user-flows.md`.
7. Run `just ready`. The tests load the new file, check that no key is missing, and render every page and the terminal
   UI snapshots in the new language.

## What the code does

| Point | `internal/i18n` today | Planned |
|---|---|---|
| Reading the files | `Load(fsys, report)` reads every `*.xlf` of a folder with the limits and checks above; `LoadEmbedded(report)` reads the folder `internal/i18n/text/` with `en.xlf` and `de.xlf`, embedded in the binary | |
| File names | not checked | a check that the name is `en.xlf` or `<trgLang>.xlf` |
| Lookup | `T` for plain keys, `Plural` for plural keys, English fallback per unit, errors through the report function; the template functions `t`, `msg`, `age`, and `utc` of `internal/web`, where `msg` puts each placeholder value in `<bdi>` | |
| Keys of the UIs | `Keys` lists every key; `Missing(lang)` lists the untranslated ones; `internal/web_text_test.go` fails on a key that the web UIs do not use or that the source lacks | the keys of `tui` in the same test |
| Key prefixes | the syntax only | the prefixes above, checked by the same test, with a key `reason.<code>` for every code and `status.<action>` for every action |
| Languages | `English` and `German` are constants; `trgLang` accepts `de` only | one row per language with tag, plural rule, and formats ([decision 0068](../decisions/0068-each-language-is-a-row-of-code.md)) |
| Plurals | `one` and `other`, the English and German rule | other categories with a new language that needs them |
| Language choice | `Match` for the header, `ParseTag` for a chosen tag, `Choose` for the choice of the user record; the table `user_languages`, the column `language`, and the audit log kind `user.language`; the operation in `service/user`, the route `POST /account/language` on both web UIs; `lang`, `Content-Language`, and `Vary` on every page | |
| Locale names of the terminal | `ParseTag` refuses `de_DE.UTF-8` | a conversion of POSIX locale names, with the terminal UI (issue #111) |
| Formats | none; `Plural` writes `count` as plain digits, `12345` | the table of formats above, and `count` with the group mark of the language |
| Gates | refuse German text and non-ASCII characters everywhere | the exception above |

