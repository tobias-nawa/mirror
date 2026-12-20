# 0068: Each language of the UIs is a row of code and one translation file

## Context

[Decision 0028](0028-web-ui-languages.md) names as a consequence: "A new language is one new file and no code change."
That does not hold. A language needs more than its text:

- A plural rule. English and German use the CLDR categories `one` and `other` with the same rule. Other languages use
  other rules or more categories, such as `few` and `many`
  ([CLDR plural rules](https://www.unicode.org/cldr/charts/latest/supplemental/language_plural_rules.html)).
- A number form: the group mark and the decimal mark.
- A writing direction. A language written right to left needs `dir="rtl"` on the page and a terminal UI that draws it.

The standard library has no locale data. `internal/i18n` holds the known languages as constants and refuses a file
whose `trgLang` it does not know.

Alternatives considered:

- Languages taken from the files alone. The plural rules and the number forms of every language would then be data,
  which is the CLDR data of a module outside the standard library, and
  [decision 0001](0001-go-static-binary-few-dependencies.md) keeps it out. A file could also add a language that no
  code was reviewed for.

## Decision

Decision: each language is a row of a table in `internal/i18n`, with its BCP 47 tag, its plural rule, and its number
form, and one translation file, because the plural rule and the number form are code that the standard library does
not have, and a closed list of languages lets `Load` refuse a file for any other language.

- This replaces the consequence "A new language is one new file and no code change" of decision 0028. The rest of
  decision 0028 stands.
- A language with the categories `one` and `other` and the English rule, written left to right, needs a row and a
  file. A language with other plural categories or written right to left needs code for them first.

## Consequences

- Adding a language is one pull request with the row, the file, and the tests, reviewed like other code.
- `Load` refuses a file with an unknown `trgLang`, so a file alone cannot add a language.
- No locale module is needed. Month and day names stay unused, because the standard library has them in English only.

## Status

Accepted.
