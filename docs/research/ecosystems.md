# Package types

For each package type: what a client asks for, where the publish time and the hashes come from, and what a mirror
has to change to hide a version. "Difficulty" is our estimate for writing the adapter
([status words](README.md#how-to-read-the-status-column)). Each adapter gets its own research before it is built.

## Overview

| Type | Difficulty | To hide a version, the mirror | Publish time | Hashes |
|---|---|---|---|---|
| Go modules | easy | filters the version list and `@latest` | `Time` in `.info`: the commit time | checksum database, checked by the client |
| PyPI | easy | drops file entries from the index page | `upload-time` per file, optional, JSON index only | `sha256` in the index, may be missing |
| npm | medium | removes versions, fixes `dist-tags`, rewrites tarball URLs | `time[version]`, full metadata only | `dist.integrity`; registry signatures |
| Cargo | medium | filters lines of the index file | `pubtime` in the index, optional | `cksum` (SHA-256) in the index |
| OCI | medium | nothing to rewrite: content is addressed by digest | none from the registry | digests |
| RubyGems | medium | filters `/info/<gem>` | `created_at` in the compact index, format version 2 | SHA-256 in `/info` |
| Maven | hard | rewrites `maven-metadata.xml` and its checksum files | `Last-Modified` header of the `.pom` | `.md5` and `.sha1` required; `.asc` signatures |
| NuGet | hard | rewrites several linked JSON documents | `published` in the registration entry, optional | package hash in the catalog (unverified) |
| APT, RPM | special | cannot filter: the metadata is signed | none per package; only whole snapshots | signed metadata lists the checksums |

RubyGems is not among the package types decided for mirror; it is listed because the incidents touch it.

## Go modules

| Fact | Status and source |
|---|---|
| Endpoints: `$module/@v/list`, `@v/$version.info`, `.mod`, `.zip`, and `$module/@latest` | confirmed, [Go modules reference](https://go.dev/ref/mod) |
| A proxy may mirror the checksum database | confirmed, same |
| `.info` holds `Time`, documented as the commit time | confirmed, same |
| Version lists and `.info` are not authenticated and may change | confirmed, same |
| The `go` command verifies the module hash against the checksum database | confirmed, same |
| The `go` command has no cooldown; the proposal is on hold | confirmed, [golang/go#76485](https://github.com/golang/go/issues/76485) |

Open question: a comment in that issue says the public proxy stores the first time it saw a version. The reference
says commit time. The adapter research must test which one `proxy.golang.org` returns, because the author of a
commit chooses its time.

## PyPI

| Fact | Status and source |
|---|---|
| Index page per project at `/simple/<project>/`, as HTML or JSON | confirmed, [PEP 503](https://peps.python.org/pep-0503/), [PEP 691](https://peps.python.org/pep-0691/) |
| `upload-time` per file is optional and exists only in the JSON form | confirmed, [PEP 700](https://peps.python.org/pep-0700/) |
| The `hashes` key must be present but may be empty; `sha256` is recommended | confirmed, [PEP 691](https://peps.python.org/pep-0691/) |
| Attestations are offered through the index (`provenance`) | confirmed, [PEP 740](https://peps.python.org/pep-0740) |
| Project status markers such as "quarantined" | unverified here, [PEP 792](https://peps.python.org/pep-0792/) |

Consequence: a file without `upload-time` or without a hash is blocked. The mirror asks for the JSON form upstream
and can still serve HTML to clients.

## npm

| Fact | Status and source |
|---|---|
| Metadata in a full and an abbreviated form; the abbreviated form is chosen by the `Accept` header | confirmed, [registry docs](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md) |
| `time` maps versions to publish times and exists only in the full form | confirmed, same |
| `dist.integrity` holds the hash; `dist.shasum` is SHA-1 | confirmed, same |
| Registry signatures are in `dist` of each version; keys at `/-/npm/v1/keys` | confirmed, [npm docs](https://docs.npmjs.com/about-registry-signatures) |
| Attestations at `/-/npm/v1/attestations/<name>@<version>` | partly: seen in the README of another proxy, not in npm's own docs |
| Audit endpoints for `npm audit` | partly: named in the [npm docs](https://docs.npmjs.com/cli/v11/commands/npm-audit), paths not seen |

Consequence: the mirror always fetches the full form upstream, decides, and builds the abbreviated form itself.
After removing versions, `dist-tags.latest` must point to a version that is still there.

## Cargo

| Fact | Status and source |
|---|---|
| Sparse index over HTTP, `config.json` with the download URL | confirmed, [registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html) |
| `pubtime` per version is optional | confirmed, same |
| `cksum` is the SHA-256 of the `.crate` file | confirmed, same |
| Cargo itself never holds back a version without `pubtime` | confirmed, [Rust blog](https://blog.rust-lang.org/2026/11/12/Rust-1.100.0/) |

Consequence: mirror blocks a version without `pubtime`, or reads the time from the registry API first. The adapter
research decides which.

## OCI

| Fact | Status and source |
|---|---|
| Manifests at `/v2/<name>/manifests/<tag-or-digest>`, blobs at `/v2/<name>/blobs/<digest>` | confirmed, [distribution spec](https://github.com/opencontainers/distribution-spec/blob/main/spec.md) |
| Referrers at `/v2/<name>/referrers/<digest>`, used for signatures | confirmed, same |
| The registry gives no time at which a tag was pushed | unverified: the specification shows no such field |

Consequence: no cooldown by publish time. The mirror records the digest a tag pointed to when first seen and raises
an alert when the tag moves.

## Maven

| Fact | Status and source |
|---|---|
| `maven-metadata.xml` lists versions and is deployed with checksum files | confirmed, [Maven docs](https://maven.apache.org/repositories/metadata.html) |
| `.md5` and `.sha1` are required on Maven Central; `.sha256` and `.sha512` are optional; every file has a `.asc` signature | confirmed, [Central requirements](https://central.sonatype.org/publish/requirements/) |
| The publish time is only the `Last-Modified` header of the `.pom` | confirmed, [AWS guide](https://docs.aws.amazon.com/codeartifact/latest/ug/package-version-age-gating.md) |
| Behind another repository manager that header can be the time of caching | confirmed, [git-pkgs/proxy README](https://github.com/git-pkgs/proxy) |

Consequence: the header is trusted only for upstreams known to pass the original time through. SHA-1 alone is weak;
the hash record of the mirror uses SHA-256 of the bytes it received.

## NuGet

| Fact | Status and source |
|---|---|
| Version 3 API: service index, registration index, pages, and leaves; package content in a flat container | confirmed, [Microsoft docs](https://learn.microsoft.com/en-us/nuget/api/registration-base-url-resource) |
| `published` is optional | confirmed, same |
| An unlisted package has `published` set to the year 1900 | confirmed, same |

Consequence: a `published` value from 1900 means "unlisted", not "old". Treated as old, it would pass every
cooldown.

## APT and RPM

| Fact | Status and source |
|---|---|
| APT: `dists/<name>/InRelease` is signed and holds the checksums of the index files | confirmed, [Debian wiki](https://wiki.debian.org/DebianRepository/Format) |
| Changing an index file breaks the chain from the signed file to the package | partly: follows from the row above |
| Another proxy serves APT and RPM metadata unchanged for that reason | confirmed, [git-pkgs/proxy README](https://github.com/git-pkgs/proxy) |
| RPM: `repodata/repomd.xml` plays the same role | unverified |

Consequence: mirror passes signed metadata through unchanged and checks every package file against the checksum in
it. A delay is only possible for a whole repository, by serving the metadata of an earlier day
([decision 0011](../decisions/0011-local-cache-and-safety-rules.md) covers the cache; the delay is off by default).
