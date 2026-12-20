-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The audit log (decision 0027). An entry is never changed or deleted, and no cleanup run and no migration touches
-- it (docs/concepts/09-storage-and-cache.md, rule 7; decision 0030).

-- The kinds of entries. A later migration adds a kind with an INSERT; a kind is never changed or removed, so every
-- stored entry keeps a known kind. The audit package holds the same list and refuses to start without it.
CREATE TABLE audit_kinds (
    kind TEXT PRIMARY KEY CHECK (length(kind) BETWEEN 1 AND 64 AND NOT kind GLOB '*[^a-z.-]*')
) STRICT;

INSERT INTO audit_kinds (kind) VALUES
    ('alert.acknowledge'),
    ('cache.evict'),
    ('cache.pin'),
    ('cache.unpin'),
    ('cluster.port-close'),
    ('cluster.port-open'),
    ('config.reload'),
    ('config.start'),
    ('exemption.approve'),
    ('exemption.ask'),
    ('exemption.grant'),
    ('exemption.reject'),
    ('exemption.revoke'),
    ('exemption.withdraw'),
    ('feed.update'),
    ('login'),
    ('login.fail'),
    ('logout'),
    ('malware.mark'),
    ('malware.release'),
    ('mirror.add'),
    ('mirror.change'),
    ('mirror.remove'),
    ('package.block'),
    ('package.first-download'),
    ('package.serve'),
    ('policy.allow'),
    ('policy.allow-remove'),
    ('policy.deny'),
    ('policy.deny-remove'),
    ('publish-time.change'),
    ('quarantine.delete'),
    ('quarantine.download'),
    ('session.end'),
    ('setting.change'),
    ('token.create'),
    ('token.revoke'),
    ('token.rotate'),
    ('user.change'),
    ('user.create'),
    ('user.disable'),
    ('user.enable'),
    ('user.password');

CREATE TRIGGER audit_kinds_never_replaced BEFORE INSERT ON audit_kinds
WHEN EXISTS (SELECT 1 FROM audit_kinds k WHERE k.kind = NEW.kind)
BEGIN
    SELECT RAISE(ABORT, 'an audit log kind is never replaced');
END;

CREATE TRIGGER audit_kinds_never_changed BEFORE UPDATE ON audit_kinds
BEGIN
    SELECT RAISE(ABORT, 'an audit log kind is never changed');
END;

CREATE TRIGGER audit_kinds_never_deleted BEFORE DELETE ON audit_kinds
BEGIN
    SELECT RAISE(ABORT, 'an audit log kind is never deleted');
END;

-- Node state. One entry of the audit log. id orders the entries of this database and grows by one with each entry.
-- node and seq name the entry on every node: seq counts the entries of the node from 1 without a gap
-- (docs/concepts/06-architecture.md). Empty text means the field does not apply; no column is NULL, so that the hash
-- of an entry has one encoding.
--
-- sha256 is the SHA-256 of the entry in the encoding of the store package, which ends with prev_sha256: the hash of
-- the entry before it of the same node, or 32 zero bytes for the first. SQLite has no SHA-256 function, so the
-- triggers check the order and the link to the entry before, and the store package checks each hash.
CREATE TABLE audit_log (
    id          INTEGER PRIMARY KEY,
    node        TEXT    NOT NULL CHECK (length(node) BETWEEN 1 AND 64 AND NOT node GLOB '*[^a-z0-9-]*'),
    seq         INTEGER NOT NULL CHECK (seq > 0),
    at          INTEGER NOT NULL,
    kind        TEXT    NOT NULL REFERENCES audit_kinds (kind),
    -- user:<id>, token:<id>, local:<operating system user>, address:<client address>, or system.
    actor       TEXT    NOT NULL CHECK (length(actor) <= 300 AND (actor = 'system' OR actor GLOB 'user:?*'
                                        OR actor GLOB 'token:?*' OR actor GLOB 'local:?*'
                                        OR actor GLOB 'address:?*')),
    port        TEXT    NOT NULL CHECK (port IN ('', 'repository', 'user', 'admin', 'local')),
    address     TEXT    NOT NULL CHECK (length(address) <= 64),
    mirror      TEXT    NOT NULL CHECK (length(mirror) <= 128),
    package     TEXT    NOT NULL CHECK (length(CAST(package AS BLOB)) <= 1024),
    version     TEXT    NOT NULL CHECK (length(CAST(version AS BLOB)) <= 256),
    file        TEXT    NOT NULL CHECK (length(CAST(file AS BLOB)) <= 1024),
    -- The reason code, and for dry run the code of the block that did not apply (docs/concepts/04-policy-model.md).
    code        TEXT    NOT NULL CHECK (length(code) <= 64 AND NOT code GLOB '*[^a-z0-9-]*'),
    would_block TEXT    NOT NULL CHECK (length(would_block) <= 64 AND NOT would_block GLOB '*[^a-z0-9-]*'),
    -- The reason a person wrote for a change.
    reason      TEXT    NOT NULL CHECK (length(CAST(reason AS BLOB)) <= 4096),
    details     TEXT    NOT NULL CHECK (length(CAST(details AS BLOB)) <= 16384 AND json_valid(details)
                                        AND json_type(details) = 'object'),
    prev_sha256 BLOB    NOT NULL CHECK (length(prev_sha256) = 32),
    sha256      BLOB    NOT NULL CHECK (length(sha256) = 32),
    UNIQUE (node, seq)
) STRICT;

CREATE INDEX audit_log_by_time ON audit_log (at);
CREATE INDEX audit_log_by_package ON audit_log (package, version);
CREATE INDEX audit_log_by_actor ON audit_log (actor);
CREATE INDEX audit_log_by_address ON audit_log (address);

-- An INSERT OR REPLACE would delete the old entry without a delete trigger (https://www.sqlite.org/lang_conflict.html).
CREATE TRIGGER audit_log_never_replaced BEFORE INSERT ON audit_log
WHEN EXISTS (SELECT 1 FROM audit_log a WHERE a.id = NEW.id OR (a.node = NEW.node AND a.seq = NEW.seq))
BEGIN
    SELECT RAISE(ABORT, 'an audit log entry is never replaced');
END;

-- The store writes the id itself, so an entry cannot be put between two others.
CREATE TRIGGER audit_log_in_order BEFORE INSERT ON audit_log
WHEN NEW.id IS NOT (SELECT ifnull(max(id), 0) + 1 FROM audit_log)
BEGIN
    SELECT RAISE(ABORT, 'an audit log entry takes the next id');
END;

CREATE TRIGGER audit_log_chain BEFORE INSERT ON audit_log
WHEN NEW.seq IS NOT (SELECT ifnull(max(seq), 0) + 1 FROM audit_log a WHERE a.node = NEW.node)
  OR NEW.prev_sha256 IS NOT ifnull((SELECT a.sha256 FROM audit_log a WHERE a.node = NEW.node AND a.seq = NEW.seq - 1),
                                   zeroblob(32))
BEGIN
    SELECT RAISE(ABORT, 'an audit log entry continues the chain of its node');
END;

CREATE TRIGGER audit_log_never_changed BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'an audit log entry is never changed');
END;

CREATE TRIGGER audit_log_never_deleted BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'an audit log entry is never deleted');
END;
