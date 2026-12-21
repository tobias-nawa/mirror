-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- Exemptions and the requests for them (docs/concepts/04-policy-model.md, "Entries and exemptions";
-- docs/concepts/05-roles-and-auth.md; docs/concepts/08-api.md, "Changes").
--
-- The table exemptions is built again. AUTOINCREMENT keeps the id of a revoked exemption from being given to a later
-- one, so an id in the audit log names one exemption forever. type is the package type of the mirror when the
-- exemption was granted, so an exemption is never read by the rules of another package type. request_id names the
-- request it approved. The key of an active exemption is its mirror, package, and version; an expired one stays and
-- does not count, so the key is checked against the expiry by a trigger instead of a unique index. Schema version 9
-- had no writer for this table; a row from it has no known type, and the copy refuses it by the name of the
-- constraint, so the upgrade stops with that name instead of guessing.

CREATE TABLE exemptions_10 (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    mirror       TEXT    NOT NULL CHECK (mirror <> ''),
    type         TEXT    NOT NULL CONSTRAINT exemption_has_package_type
                         CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm', 'apt', 'apk',
                                         'pacman')),
    package      TEXT    NOT NULL CHECK (package <> '' AND instr(package, '*') = 0),
    version      TEXT    NOT NULL CHECK (version <> ''),
    owner        TEXT    NOT NULL CHECK (owner <> ''),
    reason       TEXT    NOT NULL CHECK (reason <> ''),
    expires_at   INTEGER NOT NULL,
    -- NULL for a grant without a request.
    request_id   INTEGER CHECK (request_id > 0),
    requested_by TEXT    NOT NULL CHECK (requested_by <> ''),
    approved_by  TEXT    NOT NULL CHECK (approved_by <> ''),
    approved_at  INTEGER NOT NULL,
    CHECK (expires_at > approved_at)
) STRICT;

INSERT INTO exemptions_10 (id, mirror, type, package, version, owner, reason, expires_at, requested_by, approved_by,
                           approved_at)
SELECT id, mirror, '', package, version, owner, reason, expires_at, requested_by, approved_by, approved_at
FROM exemptions;

DROP TABLE exemptions;
ALTER TABLE exemptions_10 RENAME TO exemptions;
CREATE INDEX exemptions_by_mirror ON exemptions (mirror, package, version);

-- An exemption is never replaced, and an active one is never granted twice. Only its expiry changes, and only to an
-- earlier time that is still after the approval: a longer exemption is a new decision. Revoking deletes it. The
-- limits are those of the schema of the API.
CREATE TRIGGER exemptions_never_replaced BEFORE INSERT ON exemptions
WHEN EXISTS (SELECT 1 FROM exemptions e
             WHERE e.id = NEW.id OR (e.mirror = NEW.mirror AND e.package = NEW.package AND e.version = NEW.version
                                     AND e.expires_at > NEW.approved_at))
BEGIN
    SELECT RAISE(ABORT, 'an exemption is never replaced, and an active one is never granted twice');
END;

CREATE TRIGGER exemptions_only_shortened BEFORE UPDATE ON exemptions
WHEN NEW.id <> OLD.id OR NEW.mirror <> OLD.mirror OR NEW.type <> OLD.type OR NEW.package <> OLD.package
    OR NEW.version <> OLD.version OR NEW.owner <> OLD.owner OR NEW.reason <> OLD.reason
    OR NEW.request_id IS NOT OLD.request_id OR NEW.requested_by <> OLD.requested_by
    OR NEW.approved_by <> OLD.approved_by OR NEW.approved_at <> OLD.approved_at OR NEW.expires_at >= OLD.expires_at
BEGIN
    SELECT RAISE(ABORT, 'an exemption only gets an earlier expiry; a longer one is a new decision');
END;

CREATE TRIGGER exemptions_fit BEFORE INSERT ON exemptions
WHEN length(CAST(NEW.package AS BLOB)) > 1024 OR length(CAST(NEW.version AS BLOB)) > 256
    OR length(CAST(NEW.reason AS BLOB)) > 4096 OR length(CAST(NEW.owner AS BLOB)) > 4096
    OR length(CAST(NEW.mirror AS BLOB)) > 63
BEGIN
    SELECT RAISE(ABORT, 'an exemption is longer than the API allows');
END;

-- An exemption decides from the next request: every grant, shortening, and revocation counts the changes of the
-- database part of the policy up, as an entry does.
CREATE TRIGGER exemptions_count_insert AFTER INSERT ON exemptions
BEGIN
    UPDATE policy_entry_changes SET n = n + 1;
END;

CREATE TRIGGER exemptions_count_update AFTER UPDATE ON exemptions
BEGIN
    UPDATE policy_entry_changes SET n = n + 1;
END;

CREATE TRIGGER exemptions_count_delete AFTER DELETE ON exemptions
BEGIN
    UPDATE policy_entry_changes SET n = n + 1;
END;

-- A request for an exemption: a recorded ask that lets nothing through. requester_id is the user it belongs to: the
-- owner of a personal token, or the admin who created a machine token; requested_by is the token that asked.
-- block_code is the block when it was asked, and block_until the end of the cooldown, after which an open request
-- reads as closed; a new request of the user for the version stores that state, decided by system. A request is
-- never deleted, and it leaves the state open once, to the decision.
CREATE TABLE exemption_requests (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    mirror           TEXT    NOT NULL CHECK (mirror <> ''),
    type             TEXT    NOT NULL CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm',
                                                      'apt', 'apk', 'pacman')),
    package          TEXT    NOT NULL CHECK (package <> '' AND instr(package, '*') = 0),
    version          TEXT    NOT NULL CHECK (version <> ''),
    reason           TEXT    NOT NULL CHECK (reason <> ''),
    requester_id     INTEGER NOT NULL CHECK (requester_id > 0),
    requested_by     TEXT    NOT NULL CHECK (requested_by <> ''),
    block_code       TEXT    NOT NULL CHECK (block_code IN ('cooldown-active', 'publish-time-missing')),
    block_until      INTEGER,
    created_at       INTEGER NOT NULL,
    state            TEXT    NOT NULL CHECK (state IN ('open', 'approved', 'rejected', 'withdrawn', 'closed')),
    decided_by       TEXT    CHECK (decided_by <> ''),
    decided_at       INTEGER,
    rejection_reason TEXT    CHECK (rejection_reason <> ''),
    exemption_id     INTEGER CHECK (exemption_id > 0),
    CHECK ((block_code = 'cooldown-active') = (block_until IS NOT NULL)),
    CHECK ((state = 'open') = (decided_by IS NULL) AND (state = 'open') = (decided_at IS NULL)),
    CHECK ((state = 'approved') = (exemption_id IS NOT NULL)),
    CHECK ((state = 'rejected') = (rejection_reason IS NOT NULL))
) STRICT;

CREATE UNIQUE INDEX exemption_requests_open_once ON exemption_requests (requester_id, mirror, package, version)
WHERE state = 'open';

CREATE TRIGGER exemption_requests_never_replaced BEFORE INSERT ON exemption_requests
WHEN EXISTS (SELECT 1 FROM exemption_requests r WHERE r.id = NEW.id) OR NEW.state <> 'open'
BEGIN
    SELECT RAISE(ABORT, 'a request is never replaced, and it starts open');
END;

CREATE TRIGGER exemption_requests_decided_once BEFORE UPDATE ON exemption_requests
WHEN OLD.state <> 'open' OR NEW.id <> OLD.id OR NEW.mirror <> OLD.mirror OR NEW.type <> OLD.type
    OR NEW.package <> OLD.package OR NEW.version <> OLD.version OR NEW.reason <> OLD.reason
    OR NEW.requester_id <> OLD.requester_id OR NEW.requested_by <> OLD.requested_by
    OR NEW.block_code <> OLD.block_code OR NEW.block_until IS NOT OLD.block_until OR NEW.created_at <> OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'a request is decided once, and only its decision changes');
END;

CREATE TRIGGER exemption_requests_never_deleted BEFORE DELETE ON exemption_requests
BEGIN
    SELECT RAISE(ABORT, 'a request is never deleted');
END;

CREATE TRIGGER exemption_requests_fit BEFORE INSERT ON exemption_requests
WHEN length(CAST(NEW.package AS BLOB)) > 1024 OR length(CAST(NEW.version AS BLOB)) > 256
    OR length(CAST(NEW.reason AS BLOB)) > 4096 OR length(CAST(NEW.mirror AS BLOB)) > 63
BEGIN
    SELECT RAISE(ABORT, 'a request is longer than the API allows');
END;

CREATE TRIGGER exemption_requests_rejection_fits BEFORE UPDATE ON exemption_requests
WHEN length(CAST(NEW.rejection_reason AS BLOB)) > 4096
BEGIN
    SELECT RAISE(ABORT, 'a rejection reason is longer than the API allows');
END;

-- A sight of a version: the upstream metadata listed this exact version when a pull of one of its files was decided,
-- whatever the decision. It is the record of a version that has no publish time and no hash record, such as one
-- blocked with publish-time-missing, so that it can be asked for (docs/concepts/04-policy-model.md). package is the
-- name in its normal form and version the exact key of the package type; nothing comes from the request. A sight is
-- written once and kept, like a publish time, and a package holds at most 100000 of them: more versions than any
-- registry lists, so a hostile upstream cannot grow the table without bound.
CREATE TABLE version_sights (
    type          TEXT    NOT NULL CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm',
                                                   'apt', 'apk', 'pacman')),
    package       TEXT    NOT NULL CHECK (package <> ''),
    version       TEXT    NOT NULL CHECK (version <> ''),
    first_seen_at INTEGER NOT NULL,
    PRIMARY KEY (type, package, version)
) STRICT;

CREATE TRIGGER version_sights_never_replaced BEFORE INSERT ON version_sights
WHEN EXISTS (SELECT 1 FROM version_sights v
             WHERE v.type = NEW.type AND v.package = NEW.package AND v.version = NEW.version)
BEGIN
    SELECT RAISE(ABORT, 'a sight of a version is never replaced');
END;

-- The sights of each package, counted on insert, so that the bound costs one read and not a count of the rows.
CREATE TABLE version_sight_counts (
    type    TEXT    NOT NULL,
    package TEXT    NOT NULL,
    n       INTEGER NOT NULL CHECK (n >= 0),
    PRIMARY KEY (type, package)
) STRICT;

CREATE TRIGGER version_sights_fit BEFORE INSERT ON version_sights
WHEN length(CAST(NEW.package AS BLOB)) > 1024 OR length(CAST(NEW.version AS BLOB)) > 256
    OR (SELECT c.n FROM version_sight_counts c WHERE c.type = NEW.type AND c.package = NEW.package) >= 100000
BEGIN
    SELECT RAISE(ABORT, 'a sight of a version is longer than allowed, or its package has too many');
END;

CREATE TRIGGER version_sights_count AFTER INSERT ON version_sights
BEGIN
    INSERT INTO version_sight_counts (type, package, n) VALUES (NEW.type, NEW.package, 1)
    ON CONFLICT (type, package) DO UPDATE SET n = n + 1;
END;

CREATE TRIGGER version_sights_never_changed BEFORE UPDATE ON version_sights
BEGIN
    SELECT RAISE(ABORT, 'a sight of a version is never changed');
END;

CREATE TRIGGER version_sights_never_deleted BEFORE DELETE ON version_sights
BEGIN
    SELECT RAISE(ABORT, 'a sight of a version is never deleted');
END;

-- shortenExemption writes its own kind (docs/concepts/08-api.md, "Audit log entries").
INSERT INTO audit_kinds (kind) VALUES ('exemption.shorten');
