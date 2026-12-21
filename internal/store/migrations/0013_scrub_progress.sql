-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The progress of the scrub, which reads every stored file once per cache.scrub_interval
-- (docs/concepts/09-storage-and-cache.md, "Scrub"). Node state: each node reads its own files, so the table is
-- written without a command. It has one row, written the first time a pass starts.
CREATE TABLE scrub_progress (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    -- The pass that runs: its start, the area it reads, and the name of the last file it read there. All NULL when
    -- no pass runs; after_sha256 is NULL at the start of an area.
    pass_started_at  INTEGER,
    area             TEXT    CHECK (area IN ('blobs', 'quarantine')),
    after_sha256     TEXT    CHECK (length(after_sha256) = 64 AND NOT after_sha256 GLOB '*[^0-9a-f]*'),
    -- The share of the running pass that is done.
    percent          INTEGER NOT NULL CHECK (percent BETWEEN 0 AND 100),
    -- The last pass that finished. Both NULL before the first one.
    last_started_at  INTEGER,
    last_finished_at INTEGER,
    CHECK ((pass_started_at IS NULL) = (area IS NULL)),
    CHECK (after_sha256 IS NULL OR area IS NOT NULL),
    CHECK ((last_started_at IS NULL) = (last_finished_at IS NULL))
) STRICT;

-- The scrub writes this kind when it finds a stored file whose content does not match its name: the entry holds
-- both hashes, which the alert blob-damaged never shows (docs/concepts/09-storage-and-cache.md, "On a mismatch").
INSERT INTO audit_kinds (kind) VALUES ('blob.damage');

-- The alert of a damaged file names it by its hash record, which the scrub finds by the sha256 of the name. The
-- name is the same as in the migration of malware releases, which may come first.
CREATE INDEX IF NOT EXISTS hash_records_by_sha256 ON hash_records (sha256);
