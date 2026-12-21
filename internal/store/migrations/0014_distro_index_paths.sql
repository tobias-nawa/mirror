-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The index files that clients of a mirror of a Linux distribution fetched, so that mirror finds the packages of an
-- index again after a restart (decision 0084). Node state: each node records what its clients fetched, and the
-- adapter checks every path against the Release file of the upstream again before it reads the index. One row per
-- mirror, upstream, and index folder, with the latest path; seq orders the rows, and the store keeps the newest
-- ones of each mirror and upstream.
CREATE TABLE distro_index_paths (
    type     TEXT    NOT NULL CHECK (type <> ''),
    mirror   TEXT    NOT NULL CHECK (mirror <> ''),
    upstream TEXT    NOT NULL CHECK (upstream <> ''),
    dir      TEXT    NOT NULL CHECK (length(dir) <= 1024),
    path     TEXT    NOT NULL CHECK (path <> '' AND length(path) <= 1024),
    seq      INTEGER NOT NULL CHECK (seq > 0),
    PRIMARY KEY (type, mirror, upstream, dir)
) STRICT;
