# 0011: Local cache with limits and fixed safety rules

## Context

mirror stores packages locally. This makes builds faster and lets them continue when an upstream is down. Cached files
must stay trustworthy, and cleaning up the cache must not weaken protection.

## Decision

Decision: admins can set cache limits, and a fixed set of safety rules applies that no setting can turn off, because
cache size is an operating choice while file integrity is a security property.

Settings include a cache mode, a size limit, an unused-time limit, a minimum free disk share, and a maximum file size
per package type.

Fixed rules:

- Files are named by the sha256 of their content. Names never come from upstream input.
- A download is written to a temporary file, verified, and then renamed. Partial or wrong files are never served.
- The hash is verified before every serve.
- The hash record survives eviction. A file fetched again later must match the remembered hash, or it is blocked.
- Cleanup never touches the audit log.

## Consequences

- Exact defaults for the limits are set in the storage concept document.
- Encryption of cached package files is an open decision.

## Status

Accepted.
