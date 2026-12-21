-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The deny and allow entries of the admin API (docs/concepts/08-api.md, "Changes"): an entry is added and removed,
-- never edited, so the audit log names every entry that was ever in force. An INSERT OR REPLACE would change an
-- entry in place, so an insert with the id or the key of an entry that exists is refused as well. The limits are
-- those of the schema of the API: a name of 1024 bytes, a version of 256, and a reason of 4096.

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
BEGIN
    SELECT RAISE(ABORT, 'a deny entry is longer than the API allows');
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
BEGIN
    SELECT RAISE(ABORT, 'an allow entry is longer than the API allows');
END;
