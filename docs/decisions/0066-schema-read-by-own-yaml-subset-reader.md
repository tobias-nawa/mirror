# 0066: The tests read the API schema with our own reader for a strict YAML subset

## Context

The contract tests of `docs/concepts/08-api.md` read `api/openapi.yaml` in Go and validate answers against it. The
Go standard library has no YAML parser and no JSON Schema validator.

Alternatives considered:

- A YAML module and a JSON Schema module in the test tree. Two dependencies in a project that distrusts
  dependencies ([decision 0001](0001-go-static-binary-few-dependencies.md)), for a file the project writes itself.
- The schema in JSON syntax, read with `encoding/json`. JSON has no comments, so the license header needs a field of
  its own, and a reviewer reads braces and escaped quotes in long descriptions.
- Our own reader for a strict subset of YAML, and our own validator for the JSON Schema keywords the schema uses.

## Decision

Decision: the tests read the schema with our own reader for a strict subset of YAML and validate answers with our
own code for the keywords the schema uses, both on the standard library, because the file is written by the project,
a subset reader is small, and the config file takes the same path ([decision 0020](0020-config-file-format.md)).

- The subset: block maps and block lists, indented by spaces; plain and double-quoted scalars; one-line lists of
  scalars in square brackets; comments. No anchor, alias, tag, block scalar, flow map, single-quoted scalar, or second
  document. A key appears once per map.
- The validator knows the keywords the schema uses: `type`, `enum`, `const`, `pattern`, `minimum`, `maximum`,
  `minLength`, `maxLength`, `minItems`, `maxItems`, `minProperties`, `maxProperties`, `required`, `properties`,
  `additionalProperties`, `items`, `oneOf`, `propertyNames`, and `$ref`. A keyword it does not know fails the test,
  so the schema cannot use one that is not checked. The annotations `description`, `examples`, `default`, `format`,
  `writeOnly`, `contentMediaType`, and the `x-mirror-` extensions carry no check.
- The reader and the validator are used by tests only; no code of the server imports them.
- No external OpenAPI validator comes into the repository: the contract tests of `docs/concepts/08-api.md` check
  what such a tool would, and the rules of this project that it would not know.

## Consequences

- No new dependency.
- The reader and the validator need tests of their own, and the reader a fuzz test.
- A schema change that leaves the subset or uses a new keyword fails the contract test until the reader or the
  validator learns it.

## Status

Accepted.
