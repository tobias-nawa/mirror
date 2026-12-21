-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- Agreed state. The digest an OCI tag serves on a mirror, and the digest the upstream moved the tag to, with the
-- first time mirror saw that move (docs/concepts/14-oci-images.md, "When a tag moves"; decision 0081). The moved
-- digest is served once it has been seen for the cooldown; its first sight is pinned like a publish time, so an
-- upstream cannot shorten the wait by naming the same digest again. Tags are kept per mirror: two upstreams can
-- point one name to two digests.
CREATE TABLE oci_tag_digests (
    mirror        TEXT    NOT NULL CHECK (mirror <> ''),
    repository    TEXT    NOT NULL CHECK (repository <> ''),
    tag           TEXT    NOT NULL CHECK (tag <> ''),
    served_digest TEXT    NOT NULL CHECK (length(served_digest) = 71 AND served_digest GLOB 'sha256:*'
                                          AND NOT substr(served_digest, 8) GLOB '*[^0-9a-f]*'),
    moved_digest  TEXT    CHECK (moved_digest IS NULL OR (length(moved_digest) = 71 AND moved_digest GLOB 'sha256:*'
                                 AND NOT substr(moved_digest, 8) GLOB '*[^0-9a-f]*'
                                 AND moved_digest <> served_digest)),
    moved_seen_at INTEGER CHECK ((moved_digest IS NULL) = (moved_seen_at IS NULL)),
    -- The moved digest of the last tag.move entry with the code tag-moved, and when it was written, so an upstream
    -- that points the tag back and forth writes that entry once a day per digest, not once per pull.
    noted_digest  TEXT    CHECK (noted_digest IS NULL OR (length(noted_digest) = 71 AND noted_digest GLOB 'sha256:*'
                                 AND NOT substr(noted_digest, 8) GLOB '*[^0-9a-f]*')),
    noted_at      INTEGER CHECK ((noted_digest IS NULL) = (noted_at IS NULL)),
    first_seen_at INTEGER NOT NULL,
    PRIMARY KEY (mirror, repository, tag)
) STRICT;

CREATE TRIGGER oci_tag_digests_never_replaced BEFORE INSERT ON oci_tag_digests
WHEN EXISTS (SELECT 1 FROM oci_tag_digests t
             WHERE t.mirror = NEW.mirror AND t.repository = NEW.repository AND t.tag = NEW.tag)
BEGIN
    SELECT RAISE(ABORT, 'a tag digest is never replaced');
END;

CREATE TRIGGER oci_tag_digests_fixed BEFORE UPDATE ON oci_tag_digests
WHEN NEW.mirror IS NOT OLD.mirror OR NEW.repository IS NOT OLD.repository OR NEW.tag IS NOT OLD.tag
    OR NEW.first_seen_at IS NOT OLD.first_seen_at
    OR (NEW.moved_digest IS OLD.moved_digest AND NEW.moved_seen_at IS NOT OLD.moved_seen_at)
BEGIN
    SELECT RAISE(ABORT, 'a tag keeps its name, its first sight, and the first sight of its moved digest');
END;

-- A deleted row would make the next pull a first sight, which is served at once.
CREATE TRIGGER oci_tag_digests_never_deleted BEFORE DELETE ON oci_tag_digests
BEGIN
    SELECT RAISE(ABORT, 'a tag digest is never deleted');
END;

INSERT INTO audit_kinds (kind) VALUES ('tag.move');
