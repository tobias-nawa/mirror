-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The daily check for a new release of mirror and the entry of an update (docs/concepts/15-updates.md). The check
-- is node state: each node asks the release page itself, so the row is written without a command.

INSERT INTO audit_kinds (kind) VALUES ('update.install');

-- One row. sequence and revoked are the state of the release checks: the highest sequence number of a manifest
-- seen and the release keys a manifest revoked. A revocation may set the number lower, so no trigger keeps it
-- from going down. The last good result, the newest release this node accepted, stays when a later check fails.
CREATE TABLE update_check (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    sequence    INTEGER NOT NULL CHECK (sequence >= 0),
    -- A JSON array of key ids.
    revoked     TEXT    NOT NULL CHECK (json_valid(revoked) AND length(revoked) <= 1024),
    checked_at  INTEGER NOT NULL,
    outcome     TEXT    NOT NULL CHECK (outcome IN ('newest', 'available', 'cooldown', 'failed', 'refused')),
    -- Why the check failed or refused the manifest; empty otherwise.
    reason      TEXT    NOT NULL CHECK (length(reason) <= 1000),
    -- Why the newest release is unknown; empty when the release timestamp named the manifest.
    freshness   TEXT    NOT NULL CHECK (length(freshness) <= 1000),
    good_at     INTEGER,
    version     TEXT    NOT NULL CHECK (length(version) <= 64),
    published   INTEGER,
    offered     INTEGER
) STRICT;
