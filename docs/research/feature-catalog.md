# Feature catalog

Candidate features for mirror, sorted by how much they are needed. "Must" is the proposal for the first usable
version. Nothing here is decided until a concept document or a decision record says so.

## Must

| Feature | Why |
|---|---|
| Pull-through cache with a content-addressed store | builds keep working when a registry is down; a file named by its sha256 cannot be swapped unnoticed |
| Cooldown per package type, package, and version, done by rewriting metadata | hiding a version in the metadata lets the client resolve to an older one by itself, without a failed build |
| Exemptions for an exact version, with owner, reason, and expiry | a security fix must get through the cooldown, and every exception must be traceable |
| Block a version that has no publish time | clients differ here: pnpm lets such a version pass, Yarn, uv, and Renovate block it ([cooldown data](#what-clients-do-without-a-publish-time)); the mirror must not depend on the client |
| Hash record on first sight; a changed hash for a known version is a hard block and an alert | stops a file that is replaced after publication, as with the moved tags of tj-actions ([incidents](incidents.md)) |
| Hash check against upstream metadata before serving | a corrupted or swapped download never reaches a client |
| Malware feed (OSV `MAL-*` entries), checked against the cache again and again | a cooldown of 7 days misses about 45% of packages that were malicious from their first release ([numbers](#cooldown-numbers)) |
| Private namespaces that are never looked up upstream | stops dependency confusion |
| Manual allow and deny lists | the operator can react before a feed does |
| Login for the web UI and the API, on by default; tokens with scopes; roles | the closest existing tool serves its UI without a login ([existing tools](existing-tools.md)) |
| SSRF-safe upstream client | metadata and redirects are attacker controlled and must not reach internal addresses |
| Append-only audit log | after an incident the first question is who pulled the version |
| One binary, SQLite, files on disk, metrics, a health endpoint | simple to run and to back up |
| Dry-run mode per policy | a new rule can be watched before it blocks builds; JFrog documents the same first step ([source](https://docs.jfrog.com/security/docs/how-to-create-an-immature-package-policy), confirmed) |

## Should

| Feature | Why | Note |
|---|---|---|
| Flag or block install-time code | lifecycle scripts were the way in for most npm worms of 2025 and 2026 ([incidents](incidents.md)) | a script block is not enough: node-gyp/Miasma ran code through `binding.gyp` |
| Provenance check (npm attestations, PyPI PEP 740, cosign for OCI) and an alert when a package that had provenance loses it | a hijacked account often publishes without the usual build pipeline | not sufficient alone: the TanStack releases had valid provenance |
| Typosquat and new-package signals (name distance, package age, first-time publisher) | Mastra shipped a typosquat as a new dependency | heuristics; start as flags, not blocks |
| Vulnerability policy (block above a severity) | known vulnerable versions are a different risk than malware | needs a second feed |
| Handling of yanked, unpublished, and quarantined versions (PyPI PEP 792); keep the cached copy for analysis | the registry's own removal should reach clients of the mirror | |
| Cooldown profiles by URL path, so CI and developers can differ | git-pkgs/proxy has this ([existing tools](existing-tools.md)) | |
| Notifications on a block or a hash mismatch | a hash mismatch needs a person quickly | |
| Encryption of upstream credentials at rest | a copied database must not leak registry tokens | planned from the start for the database ([decision 0003](../decisions/0003-sqlite-encrypted-store.md)) |
| PostgreSQL and S3 as second backends | larger installations | behind the same interfaces |

## Later

| Feature | Why later |
|---|---|
| License policies, SBOM export | useful, but not protection against a hijacked release |
| Bundles for air-gapped networks, warming the cache from a lockfile | builds on a stable cache format |
| Hooks for outside scanners | mirror itself never unpacks or runs package content; a scanner is a separate trust decision |
| Hosting your own packages (publish) | a second product: it adds write paths and a much larger attack surface |
| Signed mirror metadata (TUF), SAML, LDAP, SCIM | first the basics with OIDC |

## Cooldown numbers

One replay of the OSV malware entries from 2026-01-01 to 2026-10-24 measured what a cooldown would have blocked
([source](https://dev.to/kielltampubolon/a-1-day-cooldown-would-have-blocked-70-of-2026s-hijacked-npm-releases-against-typosquats-7-days-20l8),
confirmed; one author, not peer reviewed).

| Cooldown | Hijacked releases of real npm packages blocked (1,336 cases) | Security fixes that arrive after disclosure (141 cases) |
|---|---|---|
| 1 day | 70.4% | not taken from the source |
| 3 days | 81.3% | 22.7% |
| 7 days | 85.1% | 46.1% |
| 14 days | 87.4% | not taken from the source |

- Packages that were malicious from their first release are a different case: a 7-day cooldown would have missed 45%
  of 10,160 npm packages (same source). They need the malware feed.
- Eye Security found that in most cases one day was enough for a malicious package to be found and removed, and
  recommends three days to cover weekends and holidays
  ([source](https://labs.eye.security/cooldown-or-compromise-the-three-day-rule-for-npm-and-pypi/), confirmed).

mirror's default is 3 days ([decision 0005](../decisions/0005-default-cooldown.md)).

## Defaults seen elsewhere

| Tool | Default cooldown | Status and source |
|---|---|---|
| pnpm 11 | 1 day (`minimumReleaseAge` 1440 minutes) | confirmed, [pnpm settings](https://pnpm.io/settings/dependency-resolution) |
| Yarn 4.15 and later | 1 day (`npmMinimalAgeGate`) | confirmed, [release notes](https://github.com/yarnpkg/berry/releases/tag/%40yarnpkg%2Fcli%2F4.15.0) |
| Deno 2.9 | 24 hours | confirmed, [Deno blog](https://deno.com/blog/v2.9) |
| npm 12 | none | confirmed, [Socket glossary](https://socket.dev/glossary/dependency-cooldown) |
| Bun | none (`null`) | confirmed, [bunfig reference](https://bun.com/docs/runtime/bunfig) |
| uv, pip | none | confirmed, [cooldowns.dev](https://cooldowns.dev/) |
| Cargo, stable since Rust 1.100 | `min-publish-age` is `"0"` | confirmed, [Rust blog](https://blog.rust-lang.org/2026/11/12/Rust-1.100.0/), [Cargo config](https://doc.rust-lang.org/cargo/reference/config.html) |
| Bundler 4.0.13 | `cooldown` exists, no default | partly, [changelog](https://raw.githubusercontent.com/rubygems/rubygems/master/CHANGELOG.md); the default is from cooldowns.dev |
| Go | no client support; the proposal is on hold | confirmed, [golang/go#76485](https://github.com/golang/go/issues/76485) |
| Dependabot | 3 days, not for security updates | confirmed, [options reference](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference) |
| Renovate | none in the core; the npm security preset waits 3 days | confirmed, [presets](https://docs.renovatebot.com/presets-security/) |
| pratique | 7 days | confirmed, [README](https://github.com/pratiquedev/pratique) |
| gem.coop (beta) | 48 hours | confirmed, [gem.coop](https://gem.coop/) |
| Aikido Safe Chain | 48 hours | confirmed, [README](https://github.com/AikidoSec/safe-chain) |
| JFrog Curation | no default; the guide suggests a 2-day dry run, then 7 to 14 days | confirmed, [JFrog docs](https://docs.jfrog.com/security/docs/how-to-create-an-immature-package-policy) |

## What clients do without a publish time

| Client | Behavior | Status and source |
|---|---|---|
| pnpm | lets the version pass (`minimumReleaseAgeIgnoreMissingTime` is true) | confirmed, [cooldowns.dev](https://cooldowns.dev/) |
| uv | treats the file as unavailable | confirmed, [cooldowns.dev](https://cooldowns.dev/) |
| Renovate 42 | treats the release as too young | confirmed, [Renovate docs](https://docs.renovatebot.com/key-concepts/minimum-release-age/) |
| Yarn | blocks | partly: read from the source code by a [secondary source](https://hidekazu-konishi.com/entry/dependency_cooldowns_by_package_manager.html), which did not test it |
| Cargo | never holds back a version without `pubtime` | confirmed, [Rust blog](https://blog.rust-lang.org/2026/11/12/Rust-1.100.0/) |

## Findings that shape the design

- Keep the publish time of the upstream. AWS warns that the `publishedTime` field of CodeArtifact is the time of
  ingestion, not of publication
  ([source](https://docs.aws.amazon.com/codeartifact/latest/ug/package-version-age-gating.md), confirmed). A mirror
  that used its own fetch time would hold back every old version it sees for the first time.
- A cooldown on the mirror and one in the client both apply; the longer one decides. This is our conclusion and is
  unverified.
- A way for security fixes to skip the cooldown is common: pnpm has an exclude list, Dependabot skips the cooldown
  for security updates (both confirmed, sources in the table above). mirror's exemptions cover this.
