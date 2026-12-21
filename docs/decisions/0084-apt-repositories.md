# 0084: An APT mirror serves the archive below its upstream and checks each package against a Packages index

## Context

An APT archive has a `Release` file for each suite, `dists/<suite>/InRelease` (clearsigned) or `Release` with the
detached `Release.gpg`. The `Release` file lists every index of the suite with its size and checksums, relative to
its folder; the `Packages` index of a component and architecture lists every package with its `Filename`, relative
to the archive root, and its `SHA256`. A flat repository keeps `Release` and `Packages` in one folder
([Debian repository format](https://wiki.debian.org/DebianRepository/Format)). apt reads `InRelease`, then the
indexes, then the packages under the URI of the source
([sources.list(5)](https://manpages.debian.org/unstable/apt/sources.list.5.en.html)), and fetches an index by its
checksum below `by-hash/` when the `Release` file sets `Acquire-By-Hash: yes`
([apt.conf(5)](https://manpages.debian.org/unstable/apt/apt.conf.5.en.html)).

The format says "Clients must require a SHA256 or a SHA512 field" and that servers should offer xz only; Debian and
Ubuntu also offer gzip (read on 2026-12-21: the `Packages` index of Debian trixie main for amd64 has 57 MB unpacked
and 13 MB as gzip). The standard library of Go reads gzip only; xz is an open decision of
[the architecture](../concepts/06-architecture.md#open-decisions).

A package path such as `pool/main/a/apt/apt_3.0_amd64.deb` names no suite, so mirror cannot tell from the path which
`Release` file covers it.

Alternatives considered:

- A list of suites, components, and architectures in the config of each mirror. It is a second list to keep in step
  with the sources of the clients.
- Remembering the fetched indexes in memory only. A client with lists from before a restart gets 403 until another
  client runs `apt-get update`.
- Reading every `Release` file below `dists/`. The upstream has no listing of its suites.
- Rewriting `InRelease` and the indexes to leave out blocked packages. That breaks the signature.

## Decision

Decision: an APT mirror serves the archive below its upstream URL, passes the `Release` files through unchanged,
serves an index file only with a checksum from the `Release` file above it, and serves a package file only when a
`Packages` index that a client of the mirror fetched names it with a sha256 or sha512, because that keeps the
signature valid, needs no list of suites, and binds every served byte to a checksum mirror fetched itself from the
configured upstream.

| Part | Rule |
|---|---|
| Path | `/apt/<mirror>/<path below the upstream URL>`; the upstream URL is the URI of the source; the path rules of [decision 0082](0082-rpm-repositories.md) |
| Metadata | `InRelease`, `Release` (at most 4 MiB), and `Release.gpg` (at most 64 KiB) in any folder go out byte for byte |
| Index files | a path below `dists/<suite>/`, or `Packages` and `Sources` of a flat repository; the package `dists`, with the sha256 from the `Release` file as its version and the sha256 and sha512 as its hashes. mirror looks for `InRelease`, then `Release`, in `dists/<suite>/` first, then in the folder of the file and the folders up to the suite, at most 6 folders; a folder whose upstream answers 404, or whose `Release` file lists no sha256 or sha512, is passed over and not asked again for 10 minutes from that first miss. One request fetches at most 2 `Release` files; past that it gets `upstream-unavailable` and the next request goes on. The first `Release` file with checksums decides; a file it does not list is blocked with `hash-missing` |
| by-hash | `<folder>/by-hash/SHA256/<hex>` and `SHA512/<hex>` stand for the entry of that checksum in the same folder |
| Release file | a path listed twice in one checksum field refuses the `Release` file. `Date` and `Valid-Until` must name the zone `UTC`, `GMT`, `Z`, or `+0000`, as the format writes them |
| Date, Valid-Until | a `Release` file whose `Valid-Until` has passed, or whose `Date` lies more than 10 seconds ahead, on the clock of mirror refuses its indexes with `upstream-unavailable`. The 10 seconds are the default of `Acquire::Max-FutureTime` in [apt.conf(5)](https://manpages.debian.org/unstable/apt/apt.conf.5.en.html); apt names no tolerance for `Valid-Until`, so mirror allows none |
| Package files | a path that ends in `.deb` or `.udeb`; mirror looks it up as `Filename` in the `Packages` indexes that clients of the mirror fetched, with the last 2 indexes of each index folder. The older index of a folder counts only after the newest, while it is in memory |
| Index folders | per mirror and upstream URL, mirror keeps `types.apt.max_index_paths` index folders (1,024 by default), in memory and in the database of the node (node state). Beyond that, the folders that never served a package go first, oldest first, then the one that served a package least recently; the folder a client fetched just now stays. So a client that fetches many indexes pushes out at most one folder that served a package |
| Package lookup | on a package that no index in memory names, mirror then takes each stored path whose folder it does not hold, finds its entry in the `Release` file of the upstream again, and reads the index through the same bounds and checksum chain; then the indexes that a `Release` file it read lists for the component and architecture of the package path (`pool/<component>/`, `_<arch>.deb`; for `all` every architecture) in folders it does not hold. A folder found that way is added only when its index names the package, and a stored folder only after its index was read, so a request for a made-up name pushes no folder out. One package request fetches at most 8 `Release` files and reads at most 4 indexes, the ones of its component and architecture first. The index reads that package requests start are bounded per mirror to 6 a minute with a burst of 4; past that a package that no index in memory names gets `upstream-unavailable` without a read. A stored path is checked again after 10 minutes, after an upstream error after 30 seconds; a request that finds the check of a folder running waits for it. A package that no index names is still blocked. Removing the mirror removes its paths |
| Packages index | read from the `.gz` file when the `Release` file lists one, else from the file the client fetched; at its `by-hash` location when the `Release` file sets `Acquire-By-Hash: yes`, so that a new index under the plain name does not change it. Its unpacked content must match the sha256 of the uncompressed `Packages` in the `Release` file. On a mismatch mirror reads the `Release` file again and the index it lists now; an index that still does not match is refused with `upstream-unavailable` and not read again for 5 minutes |
| Name and version | `Package` and `Version` of the stanza; the policy rules of the APT type ([Debian Policy 5.6.1 and 5.6.12](https://www.debian.org/doc/debian-policy/ch-controlfields.html)) check both, with epoch 0 when the version has none |
| Not listed | a package that no index names, that two stanzas name with other checksums, or whose stanza the rules refuse, gets no hash and is blocked with `hash-missing`; mirror does not fetch it, takes no name or version from its path, and records no sight of it |
| Cooldown | none ([decision 0005](0005-default-cooldown.md)) |
| Compression | gzip and uncompressed indexes are read; an index offered only as xz, bzip2, lzma, or zstd refuses its packages with `format-unsupported` until the decoder decision |

Limits, all starting values: a `Release` file lists at most 65,536 files, with lines of at most 64 KiB. A `Packages`
index is at most 1 GiB unpacked and 300,000 packages; a line is at most 256 KiB, and a stanza at most 4 MiB and 256
fields, every line counted, continuation lines included. A field named twice in one stanza, a continuation line of
`Package`, `Version`, `Filename`, `SHA256`, or `SHA512`, or a line that is neither a field nor a continuation refuses
the whole index.

mirror reads an index once per checksum, at most 1 at once per mirror with 4 more waiting; a read that no request
waits for any more is canceled. The parsed indexes stay in memory up to `types.apt.max_list_bytes` (256 MiB by
default), measured per index from the bytes of its strings and 256 bytes per package, with the fair share per
mirror and the eviction order of the RPM adapter. An index that does not fit refuses its packages with `size-limit`
and raises the alert `index-full`; mirror does not read it again for 5 minutes. These are the rules of the RPM
adapter ([decision 0082](0082-rpm-repositories.md)). What mirror remembers
about folders and indexes is kept per mirror and upstream URL.

What the client still checks: the signature of `InRelease` or `Release.gpg` with its own keys, `Valid-Until`, the
checksum of every index against the `Release` file, and the size and checksum of every package against the index.

## Consequences

- Debian and Ubuntu work now, also for a client that prefers xz: mirror reads the gzip index that the `Release` file
  lists beside it. An archive that offers xz only, as the format recommends, is refused with `format-unsupported`.
- A package can be fetched through mirror only after a client of the same mirror fetched a `Packages` index of its
  suite once. After a restart, mirror reads the stored indexes again on the first package request, so that request
  takes longer, and a package request may get `upstream-unavailable` until the indexes it needs are read.
- A repository whose `Release` file is not in `dists/<suite>/` costs a few requests before mirror finds it.
- A clock of mirror that runs ahead refuses a `Release` file shortly before its `Valid-Until`, one that runs behind
  accepts it shortly after, and refuses a `Release` file published moments ago until its `Date` is less than 10
  seconds ahead.
- A private namespace of the APT type blocks the package file. The `Release` files and indexes are fetched anyway,
  because their paths name no package. A deny entry for a package named `dists` also blocks the index files.
- No metadata cache yet ([#30](https://github.com/tobias-nawa/mirror/issues/30)): every index request fetches the
  `Release` file again.
- Follow-up: the xz decoder and a snapshot of the archive of an earlier day.

## Status

Accepted.
