# Storage

Shows how much disk the cache uses on this node, the state of cleanup and scrub, the pins, and the cache settings,
and lets an admin pin, evict, and change limits.

| Property | Value |
|---|---|
| Web UI | admin web UI, admin port 4477 ([decision 0038](../decisions/0038-port-numbers-by-first-digit.md)) |
| Roles | admin: everything (scope `cache.write`). Security admin: the page without `Change`, `Pin`, `Remove`, and `Evict` (scope `status.read`) |
| Flow | none of the six flows of [user flows](../concepts/02-user-flows.md) has a step here; the page serves the daily operation of the cache and the alerts `storage-full`, `disk-low`, and `scrub-slow` |
| Width | 100 columns at most |
| Rules | [storage and cache](../concepts/09-storage-and-cache.md), [cache keys](../use/config-reference.md#cache), [pins](../use/config-reference.md#pins) |

The frame around the page is the [layout](README.md#layout) of the web UIs.
A `!` marks something that is wrong.
Blobs, sizes, and the scrub are state of one node; the page shows the node that answers. Sizes use powers of 1000.

## Normal

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

Storage

Node            node-1
Volume          500 GB   free 212 GB (42%)   keep free 10%
Cache           31.2 GB of 50 GB   48,210 blobs   pinned 1.2 GB
Quarantine      3 files   1.9 MB                                                   [ Quarantine ]

Mirror        Mode   Used       Limit     Blobs     Pinned
npm-main      on     17.6 GB    50 GB     30,100    0.8 GB
npm-docs      on     0.5 GB     50 GB        610    0 B
npm-internal  on     0.3 GB     50 GB        312    0 B
go-main       keep   9.1 GB     50 GB     12,940    0.4 GB
pypi-html     on     3.7 GB     10 GB      4,248    0 B
oci-main      off    0 B        -              0    0 B

Cleanup         every hour   last 11:00 UTC   evicted 214 blobs, 1.1 GB
Scrub           every 7 days at most 32 MB/s   pass 41%   started 2026-12-15 03:00 UTC
                last pass finished 2026-12-15 02:41 UTC

Settings                                                         global
  Mode                     on          default                                         [ Change ]
  Size limit               50 GB       default                                         [ Change ]
  Evict unused after       90 days     default                                         [ Change ]
  Keep disk free           10%         default                                         [ Change ]
  Stale metadata if down   off         default                                         [ Change ]
  Scrub interval           7 days      default                                         [ Change ]
  Scrub rate               32 MB/s     default                                         [ Change ]
  Largest file, lifetime   per package type                                       [ Per type ]

Pins   3                                                                          [ Add pin... ]
  go-main    golang.org/x/crypto   v0.62.0    file mirror.toml:52
  npm-main   react                 all        web UI                                  [ Remove ]
  npm-main   typescript            7.1.2      web UI                                  [ Remove ]

Evict   Mirror [npm-main   v]   Package [______________]   Version [________]   [ Find blobs ]
```

## Evict a blob

`Find blobs` lists the blobs of one package. A pinned blob and a blob of a mirror in `keep` have no `Evict`.

```text
Blob            Size      Stored             Last served        Used by
sha256 9a41...  2.4 MB    2026-11-02 08:12   2026-12-17 14:05   npm-main left-pad 1.3.0   [ Evict ]
sha256 c7d0...  2.4 MB    2026-12-01 10:40   2026-12-18 09:31   npm-main left-pad 1.3.1     pinned
```

## Add a pin

```text
mirror admin                                                                          bob  admin v
Dashboard  Mirrors  Exemptions 2  Quarantine 3  Audit log  Tokens  Storage  Users  Security
----------------------------------------------------------------------------------------------------

Storage > Add pin

Mirror     [npm-main     v]
Package    [react______________]
Version    [_________]   empty: every cached version

[ Pin ]   [ Cancel ]
```

## Empty

A new installation: no mirror stored a file yet.

```text
Node            node-1
Volume          500 GB   free 488 GB (98%)   keep free 10%
Cache           0 B of 50 GB   0 blobs
Quarantine      0 files

Pins   0                                                                          [ Add pin... ]
```

## Limits cannot be met

```text
! storage full since 10:42 UTC: files pass through, not stored                     storage-full
Volume          500 GB   free 49 GB (9.8%)   keep free 10%
Cache           50 GB of 50 GB   61,377 blobs   pinned 21.4 GB
! scrub pass 9 days, interval 7 days                                                   scrub-slow
```

## Errors

```text
! not pinned: mirror oci-main has mode off
! not changed: mode off while npm-main has 2 pins: react, typescript
! not changed: size limit 400 MB is below the largest file 500 MB (npm)
! not changed: cache.max_size is set in mirror.toml line 31
! not evicted: blob is being sent; try again
```

| Line | When |
|---|---|
| `not pinned` | a pin for a mirror in `off` ([cache modes](../concepts/09-storage-and-cache.md#cache-modes)) |
| `not changed: mode off` | a mirror with pins cannot change to `off`; the line names the pins |
| `not changed: size limit` | `cache.max_size` must be at least the largest `cache.max_artifact_size` in effect |
| `not changed: set in` | the file sets the key |
| `not evicted` | the cleanup and an evict skip a blob that is being sent |

## Elements

| Element | Shows | Value from | Action |
|---|---|---|---|
| Node | the node that answers | the node id | |
| Volume | size and free space of the volume of the storage folder, and `cache.min_free_disk` | the file system; the settings | `getStorage` |
| Cache | used bytes, `cache.max_size`, blob count, pinned bytes | the blob list of this node | |
| Quarantine | files and bytes in quarantine | the files under `quarantine/` | `Quarantine` opens `quarantine-queue` |
| Mirror rows | mode, used bytes, the limit of the mirror, blobs, pinned bytes | the blob list and the settings | the mirror name opens `mirror-detail` |
| Cleanup | interval, last run, what it evicted | the cleanup job | |
| Scrub | interval, rate, progress of the pass, start, last finished pass | the scrub progress (node state) | |
| Settings | the global cache keys with the mark of their source: `default`, none for the database, or `file` with the line | `listSettings` | `Change`: `updateSettings`, scope `cache.write`; writes the audit log. A key from the file has no `Change` |
| `Per type` | `cache.max_artifact_size` and `cache.metadata_ttl` per package type, with the built-in values of [defaults per package type](../concepts/09-storage-and-cache.md#defaults-per-package-type) | `listSettings` | `updateSettings`, scope `cache.write`; writes the audit log |
| Pins | mirror, package, version or `all`, and the source: web UI or the config file with the line | `[[pins]]` | `listPins` |
| `Add pin...`, `Pin` | mirror, package, optional version | | `createPin`, scope `cache.write`; writes the audit log. A pin fetches nothing |
| `Remove` | on a pin from the web UI | | `deletePin`, scope `cache.write`; writes the audit log |
| `Find blobs` | the blobs that a mirror uses for a package or a version: hash, size, stored, last served, uses, pinned | the blob list of this node | `listBlobs` |
| `Evict` | on a blob that is not pinned and not of a mirror in `keep` | | `evictBlob`, scope `cache.write`; writes the audit log. The hash record, the metadata, and the audit log stay ([eviction](../concepts/09-storage-and-cache.md#eviction)) |
| `storage-full`, `scrub-slow` | the active alert, its start, and the numbers behind it | the alerts | |

- No setting on this page turns a check off: a file is verified in every mode
  ([fixed rules](../concepts/09-storage-and-cache.md#fixed-rules)).
- The audit log and the database are outside the storage folder, and no cleanup touches them.
