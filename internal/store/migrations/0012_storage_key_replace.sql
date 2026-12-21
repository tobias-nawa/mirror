-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- mirror storage replace-key writes its own kind at the next start (docs/concepts/11-host-operation.md, Replace the
-- key of encrypted blobs).
INSERT INTO audit_kinds (kind) VALUES ('storage.key-replace');

-- The hash records of mirrors whose upstream needs credentials (docs/concepts/09-storage-and-cache.md, Hash records
-- and their scope). Such a record belongs to its mirror alone: another mirror never reads it, so a public mirror
-- that lists the same name, version, and file never serves the private bytes. hash_records stays the type-wide
-- table of public mirrors; every row in it is public, because no mirror had credentials before this migration.
CREATE TABLE mirror_hash_records (
    mirror        TEXT    NOT NULL CHECK (mirror <> ''),
    type          TEXT    NOT NULL CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm',
                                                   'apt', 'apk', 'pacman')),
    package       TEXT    NOT NULL CHECK (package <> ''),
    version       TEXT    NOT NULL CHECK (version <> ''),
    file          TEXT    NOT NULL CHECK (file <> ''),
    sha256        TEXT    NOT NULL CHECK (length(sha256) = 64 AND NOT sha256 GLOB '*[^0-9a-f]*'),
    size          INTEGER NOT NULL CHECK (size >= 0),
    type_hash_alg TEXT    CHECK (type_hash_alg <> '' AND NOT type_hash_alg GLOB '*[^a-z0-9]*'),
    type_hash     TEXT    CHECK (type_hash <> ''),
    first_seen_at INTEGER NOT NULL,
    source        TEXT    NOT NULL CHECK (source IN ('upstream', 'first-download')),
    CHECK ((type_hash_alg IS NULL) = (type_hash IS NULL)),
    PRIMARY KEY (mirror, type, package, version, file)
) STRICT;

CREATE TRIGGER mirror_hash_records_never_replaced BEFORE INSERT ON mirror_hash_records
WHEN EXISTS (SELECT 1 FROM mirror_hash_records h WHERE h.mirror = NEW.mirror AND h.type = NEW.type
             AND h.package = NEW.package AND h.version = NEW.version AND h.file = NEW.file)
BEGIN
    SELECT RAISE(ABORT, 'a hash record is never replaced');
END;

CREATE TRIGGER mirror_hash_records_never_changed BEFORE UPDATE ON mirror_hash_records
BEGIN
    SELECT RAISE(ABORT, 'a hash record is never changed');
END;

CREATE TRIGGER mirror_hash_records_never_deleted BEFORE DELETE ON mirror_hash_records
BEGIN
    SELECT RAISE(ABORT, 'a hash record is never deleted');
END;
