# 0020: The config file is a strict subset of TOML, read by our own parser

## Context

The config file is equal to the web UI ([decision 0007](0007-config-file-equal-to-web-ui.md)), and operators write
it by hand, also during an incident. A file that mirror reads differently from what the operator wrote can turn a
control off without a message, so the reader must refuse every key it does not know, in the exact spelling. The Go
standard library has no TOML parser, and a dependency is what this project distrusts
([decision 0001](0001-go-static-binary-few-dependencies.md)).

Alternatives considered:

- TOML with a third-party module. It adds a dependency, and the module that was tested matched key names without
  regard to case and had no option to turn that off: `Cooldown = "0"` after `cooldown = "7d"` was accepted and set
  the cooldown to 0.
- JSON with comments, read by a short pass of our own in front of the standard library. Less code, but there is no
  standard for it, JSON tools refuse the file, `null` is accepted as a value, and a file edited by hand has more
  punctuation, with a comma to add in front of each new entry.
- Strict JSON. It has no comments, so `mirror config init` could not write a commented default file.

## Decision

Decision: mirror reads one config format, a strict subset of [TOML 1.0.0](https://toml.io/en/v1.0.0), with a parser
of our own on the standard library, because that is the only option that adds no dependency, keeps a standard format
with comments, and refuses every file that could mean something else than it says.

- Every file that mirror accepts is valid TOML, and a TOML tool reads it with the same values. mirror refuses some
  valid TOML, and the message says how to write it.
- Accepted: comments, `[table]` and `[[list]]` headers with dotted names, bare and double-quoted keys, strings on one
  line in double or single quotes, unsigned decimal integers, `true` and `false`, and lists of strings.
- Refused: dotted keys left of `=`, inline tables, strings over several lines, floats, dates and times, integers with
  a sign, an underscore, or a base prefix, and lists of anything but strings.
- An unknown key, a key in another case, a key defined twice, and a value of the wrong type are errors with line and
  column. Nothing is converted from one type to another.
- The subset grows only by a decision, and never beyond valid TOML.

## Consequences

- The parser is security-relevant code of our own. It is tested against the
  [toml-test](https://github.com/toml-lang/toml-test) suite (no invalid file is accepted, and every accepted file has
  the expected value) and has a fuzz target.
- The config reference and `mirror config init` use only the subset.
- A tool that writes TOML can use a form that mirror refuses, for example an inline table. Generated files must stay
  inside the subset. A second input format for generated files would need its own decision.
- Two mistakes pass in any format and need checks after parsing: a key that lands in a table of free names, and a
  look-alike character in a value. The validation step refuses unknown role names and mirror names and reports
  package names that are not ASCII.
- Moving to a full TOML parser later breaks no existing file.

## Amendment

Decision: the parser also refuses empty keys, keys in single quotes, the characters U+0080 to U+009F in a string, and
every escaped control character but `\t`, because no setting needs them, and a C1 control, `\n`, `\r`, or `\u001b`
in a value can forge a line in a log or a sequence on a terminal. TOML 1.0.0 permits all of them, so the refusal keeps
every accepted file valid TOML.

## Status

Accepted.
