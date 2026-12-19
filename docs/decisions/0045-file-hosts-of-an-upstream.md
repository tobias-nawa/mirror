# 0045: mirror fetches a file only from the upstream and its known file hosts

## Context

Package metadata names the URL of each file. Some public registries serve their files from another host than their
metadata:

| Package type | Upstream | File host | Source |
|---|---|---|---|
| PyPI | `pypi.org` | `files.pythonhosted.org` | [PyPI API, Predictable URLs](https://docs.pypi.org/api/#predictable-urls) |
| Cargo | `index.crates.io` | `static.crates.io` | the `dl` field of [index.crates.io/config.json](https://index.crates.io/config.json) |

npm, the Go module proxy, Maven Central, and NuGet serve their files from the host of the metadata.

The metadata is upstream input and attacker controlled. A file URL on any host would let whoever changed the
metadata send mirror to a host of their choice, with a hash they chose too. The SSRF-safe client stops private
addresses, not public hosts.

Alternatives considered:

- Any public host. The hash in the metadata does not help when the same party wrote the URL and the hash.
- The upstream host only. PyPI and crates.io would not work.
- Only the hosts each package type declares, with no setting. A private registry with its own file host, such as a
  CDN, could not be mirrored.

## Decision

Decision: mirror fetches a file only from the origin of the upstream, from the file hosts the package type declares
for a known public upstream, and from the hosts in `mirrors.<name>.upstream_file_hosts`, over `https`, and refuses
any other file with the code `file-host-refused`, because a file URL in hostile metadata must not choose where
mirror connects.

- `upstream_file_hosts` opens a strict default in the sense of
  [decision 0029](0029-settings-that-open-a-strict-default.md): empty by default, per mirror, with a reason and an
  owner. It holds exact host names in lower case; a scheme, a port, a path, and a wildcard are refused.
- `file-host-refused` is an error, not a decision of the policy. No allow entry, exemption, or dry run lifts it.
- The check runs on the version list too: the list leaves the file out.

## Consequences

- A registry that moves its files to a new host breaks until the adapter declares the host or an admin lists it.
- A file host still goes through the SSRF-safe client: it must have public addresses, since
  `upstream_private_host` names the host of `upstream` only.
- Every new declared host needs a primary source in the adapter.

## Status

Accepted.
