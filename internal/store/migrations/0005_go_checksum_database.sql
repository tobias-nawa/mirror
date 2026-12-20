-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The state of the reader of the Go checksum database (decision 0042). Node state: each node verifies the database
-- itself, so the tables are written without a command.

-- The latest signed tree head that mirror verified, per checksum database. size is the number of records in that
-- tree. A tree head is replaced only by a larger one and never deleted, so an older tree head cannot come back.
CREATE TABLE sumdb_latest (
    name TEXT    PRIMARY KEY CHECK (name <> ''),
    size INTEGER NOT NULL CHECK (size > 0),
    note BLOB    NOT NULL CHECK (length(note) > 0)
) STRICT;

-- REPLACE deletes the old row without the delete trigger and inserts the new one without the update trigger, so an
-- insert over a stored tree head is refused too.
CREATE TRIGGER sumdb_latest_never_replaced BEFORE INSERT ON sumdb_latest
WHEN EXISTS (SELECT 1 FROM sumdb_latest s WHERE s.name = NEW.name)
BEGIN
    SELECT RAISE(ABORT, 'a tree head of the checksum database is never replaced by an insert');
END;

CREATE TRIGGER sumdb_latest_forward BEFORE UPDATE ON sumdb_latest
WHEN NEW.name IS NOT OLD.name OR NEW.size <= OLD.size
BEGIN
    SELECT RAISE(ABORT, 'a tree head of the checksum database is replaced only by a larger one');
END;

CREATE TRIGGER sumdb_latest_never_deleted BEFORE DELETE ON sumdb_latest
BEGIN
    SELECT RAISE(ABORT, 'a tree head of the checksum database is never deleted');
END;

-- Answers of the checksum database that mirror verified: lookups and tiles, by the cache file name that
-- golang.org/x/mod/sumdb gives them, such as sum.golang.org/tile/8/0/x001/234. The reader checks each answer again
-- against the latest tree head when it uses it.
CREATE TABLE sumdb_cache (
    file TEXT PRIMARY KEY CHECK (file <> ''),
    data BLOB NOT NULL
) STRICT;
