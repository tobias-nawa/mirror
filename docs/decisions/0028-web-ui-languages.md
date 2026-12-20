# 0028: The web UIs are in English and German, from XLIFF files inside the binary

## Context

The two web UIs have text for people. Teams read it in their own language. mirror is one binary, with no build step
for a web front end ([decision 0002](0002-server-rendered-web-ui.md)) and few dependencies
([decision 0001](0001-go-static-binary-few-dependencies.md)).

Alternatives considered:

- Go code generated from the translation files. It needs a build step, and the generated code can differ from its
  source.
- A translation module. It adds a dependency for a lookup by key.

## Decision

Decision: the text of the web UIs is stored in
[XLIFF 2.0](https://docs.oasis-open.org/xliff/xliff-core/v2.0/xliff-core-v2.0.html) files, one per language, that
are part of the binary ([`embed`](https://pkg.go.dev/embed)) and read at start with
[`encoding/xml`](https://pkg.go.dev/encoding/xml), because XLIFF is a standard that translation tools read, and
this needs no dependency and no build step.

- The first languages are English and German. English is the source and the fallback.
- Only the two web UIs are translated. The command line, logs, API errors, and reason codes stay in English, so that
  scripts and searches keep working.
- The language follows the browser, and a user can choose another one.
- The text is put into the page on the server, by a function in the templates.
- A test fails when a key is missing in a language, when a key is unused, or when the placeholders of a text differ
  between two languages. A broken file stops the start.

## Consequences

- A new language is one new file and no code change.
- Translated text contains characters outside ASCII. The gates allow them only inside the translated text of such a
  file.
- The style rules for screen text hold in every language, and each language gets its own short list of rules.
- The files are our own and are still parsed with limits, like every other input.

## Status

Accepted. The consequence on new languages is replaced by [0068](0068-each-language-is-a-row-of-code.md).
