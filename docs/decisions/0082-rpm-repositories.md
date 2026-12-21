# 0082: An RPM mirror serves the tree below its upstream and checks each package against its repository

## Context

An RPM repository is a folder with `repodata/repomd.xml`. That file names the package list (`primary.xml`, mostly
compressed) with its checksum, and the package list names each package file with its checksum
([createrepo_c(8)](https://github.com/rpm-software-management/createrepo_c/blob/master/doc/createrepo_c.8.in)).
dnf reads `repomd.xml`, then the package list, then the packages under the `baseurl` of the repository
([dnf5.conf(5)](https://dnf5.readthedocs.io/en/latest/dnf5.conf.5.html)).

A distribution publishes many repositories under one tree: one per release, architecture, and kind (`os`,
`updates`, `everything`). The repositories differ in what they sign and how they compress (read on 2026-12-21):

| Repository | `repomd.xml.asc` | Package list |
|---|---|---|
| Fedora 44 | none; dnf checks `repomd.xml` against a metalink | zstd and zchunk |
| Rocky Linux 9, AlmaLinux 10 | yes | gzip |
| openSUSE Tumbleweed | yes | zstd, with sha512 |
| EPEL 9 | none | xz |

The standard library of Go reads gzip only ([package compress](https://pkg.go.dev/compress)); xz and zstd are an
open decision of [the architecture](../concepts/06-architecture.md#open-decisions).

Alternatives considered:

- One mirror per repository. Fedora alone needs several per release, and every new release needs a config change.
- Rewriting `repomd.xml` and the package list to leave out blocked packages. That breaks `repomd.xml.asc`.
- Serving a package that no package list names, by its file name. The file name is upstream text, and no checksum
  would bind the bytes.

## Decision

Decision: an RPM mirror serves the tree below its upstream URL, passes the repository metadata through unchanged,
and serves a package file only when the package list of the nearest repository above it names the file with a
sha256 or sha512 checksum, because that keeps the signature of the metadata valid, needs one mirror per upstream
tree, and binds every served byte to a checksum mirror fetched itself from the configured upstream.

| Part | Rule |
|---|---|
| Path | `/rpm/<mirror>/<path below the upstream URL>`; a path is at most 1,024 bytes and 32 segments, printable ASCII without spaces, `\`, `?`, `#`, and without empty, `.`, or `..` segments |
| Metadata | `repodata/repomd.xml`, `repomd.xml.asc`, and `repomd.xml.key` go out byte for byte; `repomd.xml` must parse and is at most 1 MiB |
| Files in `repodata/` | the package `repodata`, the checksum from `repomd.xml` of the same folder as its version; a file that `repomd.xml` does not list is blocked with `hash-missing` |
| Package files | a path that ends in `.rpm`; mirror looks for `repodata/repomd.xml` in the folder of the file and up to 3 folders above it, nearest first. A folder whose upstream answers 404 is skipped; after its second 404 within 10 minutes it is not asked for 10 minutes, unless mirror fetched its `repomd.xml` before. Any other failure ends the search with its code |
| Package list | the one `repomd.xml` names as `primary`; its unpacked content must match the `open-checksum`, or for an uncompressed list the `checksum` |
| Name and version | the name of the package, and `epoch:version-release` with epoch 0 when the list has none; the policy rules of the RPM type check both |
| Not listed | a package that no package list names, that two entries name, or whose entry the rules refuse, gets no hash and is blocked with `hash-missing`; mirror does not fetch it, takes no name or version from its path, and records no sight of it |
| Cooldown | none ([decision 0005](0005-default-cooldown.md)) |
| Compression | gzip and uncompressed lists are read. zstd, xz, bzip2, and zchunk are refused with `format-unsupported` until the decoder decision |

Limits on the package list, all starting values: 1 GiB unpacked, 300,000 packages, 1 MiB between two `<` (one
text or one tag), 64 nested elements, 4 MiB of text and attributes in one package, one `location` per package, and
the metadata time limit of the core. A list with a comment, a CDATA section, a document type, or a processing
instruction after the XML declaration is refused.

mirror reads each package list once per checksum, at most 1 at once per mirror with 4 more waiting; a read that no
request waits for any more is canceled. The parsed lists stay in memory up to `types.rpm.max_list_bytes`
(256 MiB by default), measured per list from the bytes of its strings and a fixed cost per package; a bound by the
number of packages would let a hostile upstream fill memory with long names. Each mirror that holds lists has a fair share of the limit: the limit divided by the number of
those mirrors. A new list of a mirror that stays within its share evicts lists unused for 5 minutes, the least
recently used first, and then the least recently used lists of the mirror furthest over its share, even lists in
use. A mirror over its share evicts only its own lists unused for 5 minutes. So one client that keeps every
repository of one mirror in use cannot refuse the lists of another mirror. A list that does not fit is refused
with `size-limit` and raises the alert `index-full`; mirror does not read it again for 5 minutes. The same code in `internal/ecosystem/distro` serves the other distribution types. mirror also keeps the
last 4 lists of each repository, so a client that read `repomd.xml` just before the upstream changed it still gets
its packages. What mirror remembers about the folders and lists of a repository is kept per mirror and upstream
URL.

What the client still checks: the checksum of every file against the metadata it read, the size of each package, and
with `pkg_gpgcheck` the signature of each package; with `repo_gpgcheck` the signature of `repomd.xml`.

A repository without `repomd.xml.asc`, such as Fedora, is trusted through mirror: the client with a `baseurl` on
mirror trusts the HTTPS connection to mirror, and mirror trusts its HTTPS fetch from the configured upstream. dnf
does not read the metalink then.

## Consequences

- Rocky Linux and AlmaLinux work now. Fedora, openSUSE, and EPEL are refused with `format-unsupported` until zstd and
  xz can be read.
- A private namespace of the RPM type blocks the package file. The repository metadata is fetched anyway, because
  its path names no package.
- No metadata cache yet ([#30](https://github.com/tobias-nawa/mirror/issues/30)): every package request fetches
  `repomd.xml` of its repository again.
- The client snippet sets `zchunk=False`: mirror serves no partial content, and dnf asks for zchunk metadata in
  ranges.
- Follow-up: decoders for zstd and xz, a metalink check inside mirror for repositories without a signature, zchunk
  with HTTP ranges, and a snapshot of the metadata of an earlier day.

## Status

Accepted.
