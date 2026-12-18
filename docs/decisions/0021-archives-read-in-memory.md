# 0021: Archives are read in memory with limits, never extracted or executed

## Context

Rule 4 of `AGENTS.md` said that mirror never unpacks what it downloads. The rule is there to stop three things: a
file written to disk under a name that comes from an archive, content that runs, and a small archive that expands
without bound. Reading an entry in memory does none of the three, and some checks are not possible without it:

- The hash of a Go module in the checksum database is computed over the files inside the zip, not over the zip
  ([dirhash](https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash)). Without reading the entries, mirror has no upstream
  hash for a Go module.
- The package lists of RPM and APT repositories arrive compressed, and the hashes of the packages are inside.
- What a registry says about a package and what the package contains can differ. Only the package shows it.

Alternatives considered:

- Keep "never unpack". Go modules then have no hash check against the upstream, and every flag rests on metadata
  that the publisher writes.
- Read archives in a separate process with fewer rights. That is more to build and to run on three operating
  systems. It can be added later without changing this decision.

## Decision

Decision: mirror never extracts an upstream archive to disk and never executes upstream content, and it reads inside
an archive only in memory, with fixed limits, in one package made for it, because that keeps what the rule protects
and allows the checks that need the content.

- No entry of an upstream archive is written to disk. No file path and no command is built from an entry name.
- Reading is a stream in memory with limits on the number of entries, the size of one entry, the total size after
  decompression, and the time. A file over a limit is blocked, with a reason code.
- All reading of archives and compressed data from upstream is in one package. No other package imports an archive
  or compression package for upstream data.
- What mirror reads inside an archive is used for checks only. A client always gets the stored file, byte for byte.
- The package has fuzz tests and tests with hostile archives: one that expands without bound, one with the same
  name twice, one with path names that leave the folder.

## Consequences

- The archive readers of the standard library run on hostile input. The limits and the single package keep that in
  one place that an audit can read.
- mirror and a client can read the same archive differently. A check on the content is a check of what mirror
  read, and the documentation must not claim more.
- Which package types read inside an archive, and for which check, is decided per adapter.
- Rule 4 of `AGENTS.md` and the security audit skill name the new wording.

## Status

Accepted.
