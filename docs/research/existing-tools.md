# Existing tools

Tools that sit between a package client and a registry, and what each leaves open for the goal of mirror: a
permissively licensed, self-hosted mirror with a cooldown and safe defaults. Stars, versions, and limits change;
every row was checked on 2026-12-18 ([status words](README.md#how-to-read-the-status-column)).

## Closest in purpose

| Tool | License | Package types | What it leaves open | Status and source |
|---|---|---|---|---|
| git-pkgs/proxy | GPL-3.0-or-later | 29 registries listed, cooldown for about 14 | the web UI has no login of its own; the cache-delete API, when switched on, has none either | confirmed, [README](https://github.com/git-pkgs/proxy) |
| pratique | FSL-1.1-ALv2: source available, each release becomes Apache-2.0 after two years | npm, PyPI, Composer, Go, Maven, NuGet | not open source at release time; young project (v0.4.3, 2 stars) | confirmed, [README](https://github.com/pratiquedev/pratique) |
| Verdaccio with `@verdaccio/package-filter` | MIT | npm | npm only; the age filter does nothing until rules are configured | confirmed, [plugin README](https://registry.npmjs.org/@verdaccio%2Fpackage-filter) |
| registry-gate | MIT | npm, PyPI, RubyGems, Composer, Docker, and more | calls itself a proof of concept | confirmed, [repository](https://github.com/Pirikara/registry-gate) |
| probation | Elastic License 2.0 after version 0.2.2 | npm, PyPI | not open source any more | confirmed, [repository](https://github.com/postfix/probation) |

What the two closest tools already do, so mirror does not claim it as new:

- git-pkgs/proxy hides young versions in the metadata, serves signed APT and RPM metadata unchanged, and has
  cooldown profiles in the URL path (confirmed, same README).
- pratique has a 7-day quarantine by default, applies OSV malware reports to cached packages, records the hash of
  every file when first seen, and has OIDC, SAML, LDAP, and SCIM (confirmed, same README).

## Repository managers

| Tool | License | Package types | What it leaves open | Status and source |
|---|---|---|---|---|
| Sonatype Nexus Repository, Community Edition | its own license agreement | many | limited to 40,000 components or 100,000 requests per day; telemetry cannot be switched off; age policies were announced for the paid Pro+ tier | confirmed, [usage limits](https://help.sonatype.com/en/usage-center.html), [telemetry](https://help.sonatype.com/en/nexus-repository-telemetry.html), [press release](https://www.sonatype.com/press-releases/sonatype-unveils-nexus-repository-pro-plus) |
| JFrog Artifactory with Curation | commercial | many | the "immature package" policy has no default | partly: the policy is confirmed ([docs](https://docs.jfrog.com/security/docs/how-to-create-an-immature-package-policy)); which tier includes Curation is unverified |
| Cloudsmith | hosted service | many | cooldown is a Rego policy template; not self-hosted | partly: the policy is confirmed ([docs](https://docs.cloudsmith.com/supply-chain-security/policy-as-code/cooldown-policy)); "not self-hosted" is unverified |
| AWS CodeArtifact | hosted service | Cargo, generic, Maven, npm, NuGet, PyPI, Ruby, Swift | no cooldown setting; AWS documents a CI pattern instead | confirmed, [cooldowns.dev](https://cooldowns.dev/), [AWS guide](https://docs.aws.amazon.com/codeartifact/latest/ug/package-version-age-gating.md) |
| Pulp | GPL-2.0 | RPM, Python, npm, and more | a Django application with PostgreSQL; npm pull-through is a tech preview; we found no cooldown | partly: architecture and tech preview confirmed ([architecture](https://pulpproject.org/pulpcore/docs/admin/learn/architecture/), [npm guide](https://pulpproject.org/pulp_npm/docs/user/guides/pull-through_cache/)); "no cooldown" is unverified |
| Gitea, Forgejo packages | MIT, GPL-3.0 | 23 package types | they host packages; their documentation describes no upstream proxy | unverified for the missing proxy ([Gitea docs](https://docs.gitea.com/usage/packages/overview)) |

## One package type each

| Tool | License | Package type | What it leaves open | Status and source |
|---|---|---|---|---|
| Athens | MIT | Go | filters by module path and version pattern, not by age | confirmed, [filter docs](https://docs.gomods.io/configuration/filter/) |
| goproxy | MIT | Go | a library for building a proxy | confirmed, [repository](https://github.com/goproxy/goproxy) |
| devpi | MIT | PyPI | cache, private indexes, and staging; no age filter described | confirmed, [docs](https://devpi.net/docs/devpi/devpi/stable/+doc/index.html) |
| proxpi | MIT | PyPI | cache only | confirmed, [repository](https://github.com/EpicWink/proxpi) |
| Harbor | Apache-2.0 | OCI | proxy cache for container registries only | confirmed, [docs](https://goharbor.io/docs/main/administration/configure-proxy-cache/) |
| zot | Apache-2.0 | OCI | OCI only; can verify cosign and notation signatures, off by default | confirmed, [docs](https://zotregistry.dev/v2.1.24/articles/verifying-signatures/) |
| kellnr | MIT or Apache-2.0 | Cargo | a registry for crates | confirmed, [repository](https://github.com/kellnr/kellnr) |
| Panamax | MIT or Apache-2.0 | Cargo | mirrors crates.io for offline use | confirmed, [repository](https://github.com/panamax-rs/panamax) |

## On the developer machine

These wrap the package manager or run a local proxy. They protect one machine, not a network, and they keep no
shared cache (our conclusion, unverified).

| Tool | License | Clients | Status and source |
|---|---|---|---|
| Socket Firewall (free) | PolyForm Shield 1.0.0 | npm, PyPI, Cargo | confirmed, [repository](https://github.com/SocketDev/sfw-free) |
| Datadog Supply-Chain Firewall | Apache-2.0 | npm, PyPI | confirmed, [repository](https://github.com/DataDog/supply-chain-firewall) |
| Aikido Safe Chain | AGPL or commercial | npm, PyPI | confirmed, [repository](https://github.com/AikidoSec/safe-chain) |
| safedep/pmg | Apache-2.0 | Node.js, Python; Go and Rust experimental | confirmed, [repository](https://github.com/safedep/pmg) |

## Gaps mirror aims at

1. A permissive license (MIT) for a multi-type mirror with a cooldown. The two closest tools are GPL and source
   available.
2. Safe defaults: login required from the first start, admin interface not reachable from the network.
3. An exemption workflow with owner, expiry, and audit log.
4. Blocks that explain themselves: the client error names the reason, and a page says when the version is released.
5. Cooldown for Go modules, which no client offers.
6. An alert when a known version changes, and when a tag moves.

Items 3 to 6 say what the other tools lack. That is read from their documentation on one day and is unverified.
