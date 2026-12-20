# 0044: A version with a dependency from outside the registry is blocked by default

## Context

A package can name a dependency that the client fetches from somewhere other than the registry. The client then
fetches those bytes without asking mirror, so they skip the cooldown, the hash check, and the malware check.

| Package type | Forms that name a source outside the registry | Source |
|---|---|---|
| npm | a dependency value that is a git URL, a GitHub shorthand, a tarball URL, or a local path; bundled dependencies (`bundleDependencies`), which arrive inside the tarball; a shrinkwrap file (`_hasShrinkwrap`) whose entries name other sources | [package.json](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#dependencies), [package metadata](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md) |
| Cargo | a `git` or `path` dependency | [specifying dependencies](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html) |

The [security defaults](../concepts/03-security-defaults.md#defaults) flagged the npm forms as a hint next to install
scripts and served the version.

Alternatives considered:

- A flag only. The flag is a hint, and a version with a git dependency still installs code that mirror never saw.
- A block with no setting. A team with its own packages that depend on a git repository could not use mirror for
  them.

## Decision

Decision: a version whose metadata names a dependency fetched outside mirror is blocked by default with the reason
code `external-source`, and a mirror can allow it with a reason and an owner, because those bytes skip the cooldown,
the hash check, and the malware check.

- The setting opens a strict default in the sense of [decision 0029](0029-settings-that-open-a-strict-default.md):
  off by default, per mirror, written to the audit log, and listed on the security defaults page with its reason and
  owner.
- The check runs for npm and Cargo. It comes before the allow list and the exemption, so neither lifts it, and dry
  run does not change it.
- mirror reads `dependencies`, `optionalDependencies`, and `peerDependencies` of an npm version. npm installs peer
  dependencies by default
  ([peerDependencies](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#peerdependencies)).
  A value that is a version, a range, a tag, or an `npm:` alias goes through the registry and passes.

## Consequences

- The version list leaves a blocked version out, and the client resolves to an older version or fails with the reason
  code. A package whose every version has such a dependency is not served until its mirror allows external sources.
- The npm check of a shrinkwrap file reads `npm-shrinkwrap.json` inside the tarball, in memory, with the limits of
  [decision 0021](0021-archives-read-in-memory.md). A file over a limit is blocked.
- The Cargo index has no field for a git or a path dependency, and cargo writes the registry version in place of one
  when it publishes ([registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html#json-schema),
  [multiple locations](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#multiple-locations)).
  The Cargo adapter (issue #37) says where it reads them.
- A mirror that allows external sources serves versions whose dependencies mirror never checked. The reason and the
  owner on the security defaults page keep that visible.

## Status

Accepted.
