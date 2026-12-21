-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- mirror storage replace-key writes its own kind at the next start (docs/concepts/11-host-operation.md, Replace the
-- key of encrypted blobs).
INSERT INTO audit_kinds (kind) VALUES ('storage.key-replace');

-- The hash records, publish times, and sights of mirrors whose upstream needs credentials
-- (docs/concepts/09-storage-and-cache.md, Scope of records). Such a row belongs to its mirror alone: another mirror
-- never reads it, so a public mirror that lists the same name, version, and file never serves the private bytes and
-- never takes the publish time of the private version. hash_records, publish_times, and version_sights stay the
-- type-wide tables of public mirrors; every row in them is public, because no mirror had credentials before this
-- migration.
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

CREATE TABLE mirror_publish_times (
    mirror        TEXT    NOT NULL CHECK (mirror <> ''),
    type          TEXT    NOT NULL CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm',
                                                   'apt', 'apk', 'pacman')),
    package       TEXT    NOT NULL CHECK (package <> ''),
    version       TEXT    NOT NULL CHECK (version <> ''),
    file          TEXT    NOT NULL,
    published_at  INTEGER NOT NULL,
    first_seen_at INTEGER NOT NULL,
    PRIMARY KEY (mirror, type, package, version, file)
) STRICT;

CREATE TRIGGER mirror_publish_times_never_replaced BEFORE INSERT ON mirror_publish_times
WHEN EXISTS (SELECT 1 FROM mirror_publish_times p WHERE p.mirror = NEW.mirror AND p.type = NEW.type
             AND p.package = NEW.package AND p.version = NEW.version AND p.file = NEW.file)
BEGIN
    SELECT RAISE(ABORT, 'a publish time is never replaced');
END;

CREATE TRIGGER mirror_publish_times_never_changed BEFORE UPDATE ON mirror_publish_times
BEGIN
    SELECT RAISE(ABORT, 'a publish time is never changed');
END;

CREATE TRIGGER mirror_publish_times_never_deleted BEFORE DELETE ON mirror_publish_times
BEGIN
    SELECT RAISE(ABORT, 'a publish time is never deleted');
END;

CREATE TABLE mirror_version_sights (
    mirror        TEXT    NOT NULL CHECK (mirror <> ''),
    type          TEXT    NOT NULL CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm',
                                                   'apt', 'apk', 'pacman')),
    package       TEXT    NOT NULL CHECK (package <> ''),
    version       TEXT    NOT NULL CHECK (version <> ''),
    first_seen_at INTEGER NOT NULL,
    PRIMARY KEY (mirror, type, package, version)
) STRICT;

CREATE TRIGGER mirror_version_sights_never_replaced BEFORE INSERT ON mirror_version_sights
WHEN EXISTS (SELECT 1 FROM mirror_version_sights v WHERE v.mirror = NEW.mirror AND v.type = NEW.type
             AND v.package = NEW.package AND v.version = NEW.version)
BEGIN
    SELECT RAISE(ABORT, 'a sight of a version is never replaced');
END;

-- The bound of version_sights, per mirror: a hostile upstream cannot grow the table without bound.
CREATE TABLE mirror_version_sight_counts (
    mirror  TEXT    NOT NULL,
    type    TEXT    NOT NULL,
    package TEXT    NOT NULL,
    n       INTEGER NOT NULL CHECK (n >= 0),
    PRIMARY KEY (mirror, type, package)
) STRICT;

CREATE TRIGGER mirror_version_sights_fit BEFORE INSERT ON mirror_version_sights
WHEN length(CAST(NEW.package AS BLOB)) > 1024 OR length(CAST(NEW.version AS BLOB)) > 256
    OR (SELECT c.n FROM mirror_version_sight_counts c
        WHERE c.mirror = NEW.mirror AND c.type = NEW.type AND c.package = NEW.package) >= 100000
BEGIN
    SELECT RAISE(ABORT, 'a sight of a version is longer than allowed, or its package has too many');
END;

CREATE TRIGGER mirror_version_sights_count AFTER INSERT ON mirror_version_sights
BEGIN
    INSERT INTO mirror_version_sight_counts (mirror, type, package, n) VALUES (NEW.mirror, NEW.type, NEW.package, 1)
    ON CONFLICT (mirror, type, package) DO UPDATE SET n = n + 1;
END;

CREATE TRIGGER mirror_version_sights_never_changed BEFORE UPDATE ON mirror_version_sights
BEGIN
    SELECT RAISE(ABORT, 'a sight of a version is never changed');
END;

CREATE TRIGGER mirror_version_sights_never_deleted BEFORE DELETE ON mirror_version_sights
BEGIN
    SELECT RAISE(ABORT, 'a sight of a version is never deleted');
END;
