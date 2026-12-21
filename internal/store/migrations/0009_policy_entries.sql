-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The deny and allow entries of the admin API (docs/concepts/08-api.md, "Changes"; docs/concepts/04-policy-model.md,
-- "Entries and exemptions").
--
-- The tables are built again for two columns. AUTOINCREMENT keeps the id of a removed entry from being given to a
-- later one, so an id in the audit log names one entry forever. type is the package type of the entry, also of an
-- entry on a mirror, so an entry is never read by the rules of another package type when the mirror changes its type.
-- Schema version 8 had no writer for these tables; a row on a mirror from it has no known type, and the copy refuses
-- it by the name of the constraint, so the upgrade stops with that name instead of guessing.

CREATE TABLE deny_entries_9 (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    level      TEXT    NOT NULL CHECK (level IN ('type', 'mirror')),
    -- The package type or the name of the mirror.
    scope      TEXT    NOT NULL CHECK (scope <> ''),
    type       TEXT    NOT NULL CONSTRAINT entry_has_package_type
                       CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm', 'apt', 'apk',
                                       'pacman')),
    package    TEXT    NOT NULL CHECK (package <> '' AND instr(package, '*') IN (0, length(package))),
    -- NULL: every version.
    version    TEXT    CHECK (version <> ''),
    reason     TEXT    NOT NULL CHECK (reason <> ''),
    created_by TEXT    NOT NULL CHECK (created_by <> ''),
    created_at INTEGER NOT NULL,
    CHECK (level <> 'type' OR scope = type),
    -- A prefix has no version.
    CHECK (version IS NULL OR instr(package, '*') = 0)
) STRICT;

INSERT INTO deny_entries_9 (id, level, scope, type, package, version, reason, created_by, created_at)
SELECT id, level, scope, CASE level WHEN 'type' THEN scope ELSE '' END, package, version, reason, created_by,
       created_at
FROM deny_entries;

DROP TABLE deny_entries;
ALTER TABLE deny_entries_9 RENAME TO deny_entries;
CREATE UNIQUE INDEX deny_entries_once ON deny_entries (level, scope, package, ifnull(version, ''));

CREATE TABLE allow_entries_9 (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    level      TEXT    NOT NULL CHECK (level IN ('type', 'mirror')),
    scope      TEXT    NOT NULL CHECK (scope <> ''),
    type       TEXT    NOT NULL CONSTRAINT entry_has_package_type
                       CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm', 'apt', 'apk',
                                       'pacman')),
    package    TEXT    NOT NULL CHECK (package <> '' AND instr(package, '*') = 0),
    version    TEXT    CHECK (version <> ''),
    reason     TEXT    NOT NULL CHECK (reason <> ''),
    created_by TEXT    NOT NULL CHECK (created_by <> ''),
    created_at INTEGER NOT NULL,
    CHECK (level <> 'type' OR scope = type)
) STRICT;

INSERT INTO allow_entries_9 (id, level, scope, type, package, version, reason, created_by, created_at)
SELECT id, level, scope, CASE level WHEN 'type' THEN scope ELSE '' END, package, version, reason, created_by,
       created_at
FROM allow_entries;

DROP TABLE allow_entries;
ALTER TABLE allow_entries_9 RENAME TO allow_entries;
CREATE UNIQUE INDEX allow_entries_once ON allow_entries (level, scope, package, ifnull(version, ''));

-- An entry is added and removed, never edited, so the audit log names every entry that was ever in force. An INSERT
-- OR REPLACE would change an entry in place, so an insert with the id or the key of an entry that exists is refused
-- as well. The limits are those of the schema of the API: a name of 1024 bytes, a version of 256, a reason of 4096,
-- and 10000 entries of one list on one package type or one mirror (docs/concepts/04-policy-model.md).

CREATE TRIGGER deny_entries_never_replaced BEFORE INSERT ON deny_entries
WHEN EXISTS (SELECT 1 FROM deny_entries d
             WHERE d.id = NEW.id OR (d.level = NEW.level AND d.scope = NEW.scope AND d.package = NEW.package
                                     AND ifnull(d.version, '') = ifnull(NEW.version, '')))
BEGIN
    SELECT RAISE(ABORT, 'a deny entry is never replaced');
END;

CREATE TRIGGER deny_entries_never_changed BEFORE UPDATE ON deny_entries
BEGIN
    SELECT RAISE(ABORT, 'a deny entry is never changed; remove it and add another');
END;

CREATE TRIGGER deny_entries_fit BEFORE INSERT ON deny_entries
WHEN length(CAST(NEW.package AS BLOB)) > 1024 OR length(CAST(NEW.version AS BLOB)) > 256
    OR length(CAST(NEW.reason AS BLOB)) > 4096 OR length(CAST(NEW.scope AS BLOB)) > 63
    OR (SELECT count(*) FROM deny_entries d WHERE d.level = NEW.level AND d.scope = NEW.scope) >= 10000
BEGIN
    SELECT RAISE(ABORT, 'a deny entry is longer than the API allows, or its scope holds 10000 entries');
END;

CREATE TRIGGER allow_entries_never_replaced BEFORE INSERT ON allow_entries
WHEN EXISTS (SELECT 1 FROM allow_entries d
             WHERE d.id = NEW.id OR (d.level = NEW.level AND d.scope = NEW.scope AND d.package = NEW.package
                                     AND ifnull(d.version, '') = ifnull(NEW.version, '')))
BEGIN
    SELECT RAISE(ABORT, 'an allow entry is never replaced');
END;

CREATE TRIGGER allow_entries_never_changed BEFORE UPDATE ON allow_entries
BEGIN
    SELECT RAISE(ABORT, 'an allow entry is never changed; remove it and add another');
END;

CREATE TRIGGER allow_entries_fit BEFORE INSERT ON allow_entries
WHEN length(CAST(NEW.package AS BLOB)) > 1024 OR length(CAST(NEW.version AS BLOB)) > 256
    OR length(CAST(NEW.reason AS BLOB)) > 4096 OR length(CAST(NEW.scope AS BLOB)) > 63
    OR (SELECT count(*) FROM allow_entries d WHERE d.level = NEW.level AND d.scope = NEW.scope) >= 10000
BEGIN
    SELECT RAISE(ABORT, 'an allow entry is longer than the API allows, or its scope holds 10000 entries');
END;

-- The number of changes of the entries. Every insert and every delete counts it up in its own transaction, so a
-- node that keeps the policy of a mirror with this number reads the entries again only after a change. It only
-- grows: a number that went back would let a node keep a policy without an entry that is in force.
CREATE TABLE policy_entry_changes (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    n  INTEGER NOT NULL CHECK (n >= 0)
) STRICT;

INSERT INTO policy_entry_changes (id, n) VALUES (1, 0);

CREATE TRIGGER policy_entry_changes_once BEFORE INSERT ON policy_entry_changes
BEGIN
    SELECT RAISE(ABORT, 'the count of entry changes has one row');
END;

CREATE TRIGGER policy_entry_changes_forward BEFORE UPDATE ON policy_entry_changes
WHEN NEW.id <> OLD.id OR NEW.n <= OLD.n
BEGIN
    SELECT RAISE(ABORT, 'the count of entry changes only grows');
END;

CREATE TRIGGER policy_entry_changes_never_deleted BEFORE DELETE ON policy_entry_changes
BEGIN
    SELECT RAISE(ABORT, 'the count of entry changes is never deleted');
END;

CREATE TRIGGER deny_entries_count_insert AFTER INSERT ON deny_entries
BEGIN
    UPDATE policy_entry_changes SET n = n + 1;
END;

CREATE TRIGGER deny_entries_count_delete AFTER DELETE ON deny_entries
BEGIN
    UPDATE policy_entry_changes SET n = n + 1;
END;

CREATE TRIGGER allow_entries_count_insert AFTER INSERT ON allow_entries
BEGIN
    UPDATE policy_entry_changes SET n = n + 1;
END;

CREATE TRIGGER allow_entries_count_delete AFTER DELETE ON allow_entries
BEGIN
    UPDATE policy_entry_changes SET n = n + 1;
END;
