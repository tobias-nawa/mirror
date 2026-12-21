# 0074: The web UIs ship htmx 2.0.11 as one vendored file, pinned by SHA-256

## Context

[Decision 0002](0002-server-rendered-web-ui.md) renders the web UIs on the server with `html/template` and htmx, and
vendors htmx as one file pinned by hash. It names no version and no source. Under
[decision 0001](0001-go-static-binary-few-dependencies.md) a dependency needs a pin, a license entry, and a record.

The pages run under a Content-Security-Policy with no `unsafe-*` source, no inline script, and no inline style, so
a value that escaped into a page cannot run. htmx has features that evaluate code from attributes and that inject a
style element. Each one can be turned off in the configuration of htmx
([htmx documentation, security](https://htmx.org/docs/#security)).

Alternatives considered:

- htmx 4.0.2, the version under the npm tag `next`. The tag `latest` names 2.0.11.
- No htmx until a page needs a partial update. Every page of this first step works as a plain form, but decision
  0002 names htmx, and the layout loads it once for all later pages.

## Decision

Decision: the web UIs ship `dist/htmx.min.js` of htmx 2.0.11 as `internal/web/static/htmx.min.js`, embedded in the
binary and checked against its SHA-256 at start, because 2.0.11 is the latest release of the major version 2 and a
pinned file is the dependency of decision 0002 in its smallest form.

| Item | Value |
|---|---|
| Source | the npm package `htmx.org` 2.0.11, <https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.11.tgz>, published 2026-09-22 |
| Package integrity | `sha512-Thx/WtpeOQqSrqBCw/A1cwGJGg4UrVa3+sW0GmrM3p4gJgO89ecH4qtbnyzDDWFvBTqjnIMCgELTNt636dtamA==`, as the registry states it and as the downloaded file hashes |
| File | `package/dist/htmx.min.js` of the package, unchanged, 52,182 bytes |
| File SHA-256 | `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717`, pinned in `internal/web/static.go` |
| License | 0BSD, `package/LICENSE`, copied to `LICENSES/0BSD.txt` |

- The layout sets the configuration of htmx in a `meta` element: `allowEval` and `allowScriptTags` off, so no
  attribute and no answer runs code; `includeIndicatorStyles` off, so htmx adds no style element;
  `selfRequestsOnly` on; `historyCacheSize` 0, so htmx keeps no copy of a page in the `sessionStorage` of the
  browser and removes the entry `htmx-history-cache` that an older page left there.
- The file is served from the origin of the page, under `/static/`, with an entity tag and `Cache-Control: no-cache`.

## Consequences

- A file whose hash differs from the pin stops the start, and a test fails on it.
- Updating htmx replaces the file and the pin, and needs a new record with the source and the hashes.
- The binary grows by 52 KB.
- `docs/contribute/licenses.md` lists the file, and `REUSE.toml` names its license.

## Status

Accepted.
