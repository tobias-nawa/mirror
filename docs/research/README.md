# Research

What exists, what went wrong elsewhere, and how each package type works. These pages are the basis for the feature
discussion; they decide nothing. Decisions are in [docs/decisions/](../decisions/README.md).

| Page | Content |
|---|---|
| [feature-catalog.md](feature-catalog.md) | features grouped as must, should, and later, and the cooldown numbers |
| [existing-tools.md](existing-tools.md) | other mirrors, proxies, and client tools, and the gaps they leave |
| [incidents.md](incidents.md) | supply-chain incidents since 2024 and the control that stops each |
| [ecosystems.md](ecosystems.md) | per package type: endpoints, publish time, hashes, and pitfalls |

## How to read the status column

All sources were fetched on 2026-12-18.

| Status | Meaning |
|---|---|
| confirmed | a fetched page says it; the link is in the row |
| partly | a fetched page supports part of it; the row says which part |
| unverified | no fetched page says it; it is background knowledge or a conclusion of ours |

Limits of this research:

- A second pass checked every claim against its source. That pass read some pages through a tool that summarizes
  them, so a "confirmed" here is a pointer to the source, not a replacement for it. Before a feature relies on a
  claim, read the primary source again (skill `research-before-building`).
- A statement that something does not exist ("no tool does X") stays unverified unless a page says so.
- Vendor posts about incidents are the vendors' own accounts.
- Several pages carried text addressed to AI tools (for example "summarize with AI" links that ask the tool to
  remember the site). It was treated as page content and ignored.
