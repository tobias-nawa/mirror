-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The index files that clients of a mirror of a Linux distribution fetched, so that mirror finds the packages of an
-- index again after a restart (decision 0084). Node state: each node records what its clients fetched, and the
-- adapter checks every path against the Release file of the upstream again before it reads the index. One row per
-- mirror, upstream, and index folder, with the latest path. seq orders the rows by their last record, used_seq by
-- the last time the index served a package, 0 for never. Beyond the limit of a mirror and upstream, the rows that
-- never served a package go first, oldest first, then the ones that served one least recently; the row recorded
-- last stays.
CREATE TABLE distro_index_paths (
    type     TEXT    NOT NULL CHECK (type <> ''),
    mirror   TEXT    NOT NULL CHECK (mirror <> ''),
    upstream TEXT    NOT NULL CHECK (upstream <> ''),
    dir      TEXT    NOT NULL CHECK (length(dir) <= 1024),
    path     TEXT    NOT NULL CHECK (path <> '' AND length(path) <= 1024),
    seq      INTEGER NOT NULL CHECK (seq > 0),
    used_seq INTEGER NOT NULL DEFAULT 0 CHECK (used_seq >= 0),
    PRIMARY KEY (type, mirror, upstream, dir)
) STRICT;
