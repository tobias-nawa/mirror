-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The first schema. A released migration never changes (decision 0030).
--
-- Times are INTEGER microseconds since 1970-01-01 UTC. An actor column ("_by") names who acted: a user, a token, or,
-- for a command on the host, the operating system user of the local socket as local:<user> (decision 0034). Agreed
-- state is written only by the apply function, node state by the package that owns it
-- (docs/concepts/06-architecture.md); the two never share a table.

-- Agreed state. The hash of a file the first time mirror saw it. The identity is the same on every mirror and every
-- upstream of a package type: package type, package name as the adapter of the type writes it, version, and file
-- name. A record is never changed, replaced, or deleted (docs/concepts/04-policy-model.md).
CREATE TABLE hash_records (
    type          TEXT    NOT NULL CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm',
                                                   'apt', 'apk', 'pacman')),
    package       TEXT    NOT NULL CHECK (package <> ''),
    version       TEXT    NOT NULL CHECK (version <> ''),
    file          TEXT    NOT NULL CHECK (file <> ''),
    sha256        TEXT    NOT NULL CHECK (length(sha256) = 64 AND NOT sha256 GLOB '*[^0-9a-f]*'),
    size          INTEGER NOT NULL CHECK (size >= 0),
    -- The hash in the form of the package type, where it has one, such as h1 of Go modules (decision 0042): the
    -- name of the algorithm and the value as the type writes it after the name. Both NULL for a type without one.
    type_hash_alg TEXT    CHECK (type_hash_alg <> '' AND NOT type_hash_alg GLOB '*[^a-z0-9]*'),
    type_hash     TEXT    CHECK (type_hash <> ''),
    first_seen_at INTEGER NOT NULL,
    -- upstream: the hash came from the upstream metadata. first-download: the upstream has no hash for the file,
    -- and the first download decided it (decision 0042).
    source        TEXT    NOT NULL CHECK (source IN ('upstream', 'first-download')),
    CHECK ((type_hash_alg IS NULL) = (type_hash IS NULL)),
    PRIMARY KEY (type, package, version, file)
) STRICT;

CREATE TRIGGER hash_records_never_replaced BEFORE INSERT ON hash_records
WHEN EXISTS (SELECT 1 FROM hash_records h
             WHERE h.type = NEW.type AND h.package = NEW.package AND h.version = NEW.version AND h.file = NEW.file)
BEGIN
    SELECT RAISE(ABORT, 'a hash record is never replaced');
END;

CREATE TRIGGER hash_records_never_changed BEFORE UPDATE ON hash_records
BEGIN
    SELECT RAISE(ABORT, 'a hash record is never changed');
END;

CREATE TRIGGER hash_records_never_deleted BEFORE DELETE ON hash_records
BEGIN
    SELECT RAISE(ABORT, 'a hash record is never deleted');
END;

-- Agreed state. The first publish time mirror saw for a version, written when it first reads the metadata of the
-- version, before any download, and kept for good (decision 0043). file is empty for the time of the whole version,
-- or names the file where the package type gives a time per file, as PyPI does with upload-time.
CREATE TABLE publish_times (
    type          TEXT    NOT NULL CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm',
                                                   'apt', 'apk', 'pacman')),
    package       TEXT    NOT NULL CHECK (package <> ''),
    version       TEXT    NOT NULL CHECK (version <> ''),
    file          TEXT    NOT NULL,
    published_at  INTEGER NOT NULL,
    first_seen_at INTEGER NOT NULL,
    PRIMARY KEY (type, package, version, file)
) STRICT;

CREATE TRIGGER publish_times_never_replaced BEFORE INSERT ON publish_times
WHEN EXISTS (SELECT 1 FROM publish_times p
             WHERE p.type = NEW.type AND p.package = NEW.package AND p.version = NEW.version AND p.file = NEW.file)
BEGIN
    SELECT RAISE(ABORT, 'a publish time is never replaced');
END;

CREATE TRIGGER publish_times_never_changed BEFORE UPDATE ON publish_times
BEGIN
    SELECT RAISE(ABORT, 'a publish time is never changed');
END;

CREATE TRIGGER publish_times_never_deleted BEFORE DELETE ON publish_times
BEGIN
    SELECT RAISE(ABORT, 'a publish time is never deleted');
END;

-- Node state. One row per file under blobs/, named by its sha256 (docs/concepts/09-storage-and-cache.md).
-- absent: the database knows the blob, and the file is missing or was moved to quarantine.
CREATE TABLE blobs (
    sha256    TEXT    PRIMARY KEY CHECK (length(sha256) = 64 AND NOT sha256 GLOB '*[^0-9a-f]*'),
    size      INTEGER NOT NULL CHECK (size >= 0),
    state     TEXT    NOT NULL CHECK (state IN ('present', 'absent')),
    stored_at INTEGER NOT NULL
) STRICT;

-- Node state. A use: the mirror fetched and verified the blob from its own upstream. Eviction ends a use, and the
-- file goes when no use is left.
CREATE TABLE blob_uses (
    mirror         TEXT    NOT NULL CHECK (mirror <> ''),
    sha256         TEXT    NOT NULL REFERENCES blobs (sha256),
    used_since     INTEGER NOT NULL,
    last_served_at INTEGER NOT NULL,
    PRIMARY KEY (mirror, sha256)
) STRICT;

CREATE INDEX blob_uses_by_blob ON blob_uses (sha256);

-- Agreed state. A pin keeps the blobs of a package, or of one version, of one mirror from eviction.
CREATE TABLE pins (
    id        INTEGER PRIMARY KEY,
    mirror    TEXT    NOT NULL CHECK (mirror <> ''),
    package   TEXT    NOT NULL CHECK (package <> ''),
    -- NULL: every version of the package.
    version   TEXT    CHECK (version <> ''),
    pinned_by TEXT    NOT NULL CHECK (pinned_by <> ''),
    pinned_at INTEGER NOT NULL
) STRICT;

CREATE UNIQUE INDEX pins_once ON pins (mirror, package, ifnull(version, ''));

-- Agreed state. A quarantine mark: the feed reported a version as malware, and every node moves its copy of the
-- file to quarantine/.
CREATE TABLE quarantine_marks (
    sha256    TEXT    PRIMARY KEY CHECK (length(sha256) = 64 AND NOT sha256 GLOB '*[^0-9a-f]*'),
    type      TEXT    NOT NULL CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm',
                                               'apt', 'apk', 'pacman')),
    package   TEXT    NOT NULL CHECK (package <> ''),
    version   TEXT    NOT NULL CHECK (version <> ''),
    -- The id of the feed entry, such as an OSV id.
    report    TEXT    NOT NULL CHECK (report <> ''),
    marked_at INTEGER NOT NULL
) STRICT;

-- Node state. A file under quarantine/ of this node. blob-damaged: the scrub or a serve found bytes whose hash
-- differs from the name of the blob; the file is kept under the hash of the bytes found.
CREATE TABLE quarantine_files (
    sha256          TEXT    PRIMARY KEY CHECK (length(sha256) = 64 AND NOT sha256 GLOB '*[^0-9a-f]*'),
    cause           TEXT    NOT NULL CHECK (cause IN ('malware', 'blob-damaged')),
    -- The name of the damaged blob; NULL for malware.
    expected_sha256 TEXT    CHECK (length(expected_sha256) = 64 AND NOT expected_sha256 GLOB '*[^0-9a-f]*'),
    moved_at        INTEGER NOT NULL,
    CHECK ((cause = 'blob-damaged') = (expected_sha256 IS NOT NULL))
) STRICT;

-- Agreed state. A setting saved in the admin web UI or the admin API, for a key the config file does not set
-- (decision 0007). The key is the path of docs/use/config-reference.md, such as mirrors.npm-main.policy.cooldown.
CREATE TABLE settings (
    key        TEXT    PRIMARY KEY CHECK (key <> ''),
    value      TEXT    NOT NULL,
    reason     TEXT    NOT NULL,
    owner      TEXT    NOT NULL,
    changed_by TEXT    NOT NULL CHECK (changed_by <> ''),
    changed_at INTEGER NOT NULL
) STRICT;

-- Agreed state. A deny entry names a package, a name prefix with a trailing '*', or one exact version, on a package
-- type or on a mirror (docs/concepts/04-policy-model.md). The prefix '*' alone is allowed and denies every
-- package of its scope.
CREATE TABLE deny_entries (
    id         INTEGER PRIMARY KEY,
    level      TEXT    NOT NULL CHECK (level IN ('type', 'mirror')),
    -- The package type or the name of the mirror.
    scope      TEXT    NOT NULL CHECK (scope <> ''),
    package    TEXT    NOT NULL CHECK (package <> '' AND instr(package, '*') IN (0, length(package))),
    -- NULL: every version.
    version    TEXT    CHECK (version <> ''),
    reason     TEXT    NOT NULL CHECK (reason <> ''),
    created_by TEXT    NOT NULL CHECK (created_by <> ''),
    created_at INTEGER NOT NULL,
    CHECK (level <> 'type' OR scope IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm', 'apt', 'apk',
                                        'pacman')),
    -- A prefix has no version.
    CHECK (version IS NULL OR instr(package, '*') = 0)
) STRICT;

CREATE UNIQUE INDEX deny_entries_once ON deny_entries (level, scope, package, ifnull(version, ''));

-- Agreed state. An allow entry names a package or one exact version, never a prefix.
CREATE TABLE allow_entries (
    id         INTEGER PRIMARY KEY,
    level      TEXT    NOT NULL CHECK (level IN ('type', 'mirror')),
    scope      TEXT    NOT NULL CHECK (scope <> ''),
    package    TEXT    NOT NULL CHECK (package <> '' AND instr(package, '*') = 0),
    version    TEXT    CHECK (version <> ''),
    reason     TEXT    NOT NULL CHECK (reason <> ''),
    created_by TEXT    NOT NULL CHECK (created_by <> ''),
    created_at INTEGER NOT NULL,
    CHECK (level <> 'type' OR scope IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm', 'apt', 'apk',
                                        'pacman'))
) STRICT;

CREATE UNIQUE INDEX allow_entries_once ON allow_entries (level, scope, package, ifnull(version, ''));

-- Agreed state. An approved exemption: one exact version on one mirror until it expires. An expired exemption
-- decides nothing; it is compared with the current time when it is read.
CREATE TABLE exemptions (
    id           INTEGER PRIMARY KEY,
    mirror       TEXT    NOT NULL CHECK (mirror <> ''),
    package      TEXT    NOT NULL CHECK (package <> ''),
    version      TEXT    NOT NULL CHECK (version <> ''),
    owner        TEXT    NOT NULL CHECK (owner <> ''),
    reason       TEXT    NOT NULL CHECK (reason <> ''),
    expires_at   INTEGER NOT NULL,
    requested_by TEXT    NOT NULL CHECK (requested_by <> ''),
    approved_by  TEXT    NOT NULL CHECK (approved_by <> ''),
    approved_at  INTEGER NOT NULL,
    CHECK (expires_at > approved_at),
    UNIQUE (mirror, package, version)
) STRICT;

-- Agreed state. A release of one exact version that the feed reports as malware, on one mirror, until it expires
-- (decision 0029).
CREATE TABLE malware_releases (
    id          INTEGER PRIMARY KEY,
    mirror      TEXT    NOT NULL CHECK (mirror <> ''),
    package     TEXT    NOT NULL CHECK (package <> ''),
    version     TEXT    NOT NULL CHECK (version <> ''),
    owner       TEXT    NOT NULL CHECK (owner <> ''),
    reason      TEXT    NOT NULL CHECK (reason <> ''),
    expires_at  INTEGER NOT NULL,
    released_by TEXT    NOT NULL CHECK (released_by <> ''),
    released_at INTEGER NOT NULL,
    CHECK (expires_at > released_at),
    UNIQUE (mirror, package, version)
) STRICT;

-- Agreed state. A user has one role (docs/concepts/05-roles-and-auth.md). Names differ in more than case, so that
-- "Admin" cannot stand next to "admin".
CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    name          TEXT    NOT NULL UNIQUE COLLATE NOCASE CHECK (name <> ''),
    role          TEXT    NOT NULL CHECK (role IN ('reader', 'developer', 'security-admin', 'admin')),
    kind          TEXT    NOT NULL CHECK (kind IN ('local', 'oidc', 'break-glass')),
    -- The Argon2id hash, sealed per field with AES-GCM. NULL for an OIDC user, who has no password in mirror.
    password_hash BLOB    CHECK (length(password_hash) > 0),
    oidc_issuer   TEXT    CHECK (oidc_issuer <> ''),
    oidc_subject  TEXT    CHECK (oidc_subject <> ''),
    disabled      INTEGER NOT NULL CHECK (disabled IN (0, 1)),
    created_at    INTEGER NOT NULL,
    CHECK ((kind = 'oidc') = (password_hash IS NULL)),
    CHECK ((kind = 'oidc') = (oidc_issuer IS NOT NULL)),
    CHECK ((kind = 'oidc') = (oidc_subject IS NOT NULL)),
    CHECK (kind <> 'break-glass' OR role = 'admin'),
    UNIQUE (oidc_issuer, oidc_subject)
) STRICT;

CREATE UNIQUE INDEX users_one_break_glass ON users (kind) WHERE kind = 'break-glass';

-- Always empty: the parent of tokens.scopes_open. A token whose scopes_open is still set breaks its deferred foreign
-- key, so the transaction that creates the token cannot commit before it closes the scopes.
CREATE TABLE token_scopes_open (
    id INTEGER PRIMARY KEY
) STRICT;

CREATE TRIGGER token_scopes_open_stays_empty BEFORE INSERT ON token_scopes_open
BEGIN
    SELECT RAISE(ABORT, 'token_scopes_open stays empty');
END;

-- Agreed state. A token is stored as its id and the SHA-256 of its secret, never the secret. Expired and revoked
-- tokens stay (docs/concepts/05-roles-and-auth.md).
CREATE TABLE tokens (
    id            TEXT    PRIMARY KEY CHECK (id <> ''),
    kind          TEXT    NOT NULL CHECK (kind IN ('pull', 'api')),
    name          TEXT    NOT NULL CHECK (name <> ''),
    -- NULL: a machine token.
    owner_id      INTEGER REFERENCES users (id),
    secret_sha256 BLOB    NOT NULL UNIQUE CHECK (length(secret_sha256) = 32),
    created_by    TEXT    NOT NULL CHECK (created_by <> ''),
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    revoked_at    INTEGER,
    -- The token that this one replaced by rotation.
    rotated_from  TEXT    REFERENCES tokens (id),
    -- 1 while the transaction that creates the token writes its scopes; that transaction sets it to NULL before it
    -- commits, and it never comes back. SQLite has no id of a transaction, so this marker stands for one: the
    -- deferred foreign key to the empty table refuses a commit that leaves it set
    -- (https://www.sqlite.org/foreignkeys.html#fk_deferred).
    scopes_open   INTEGER CHECK (scopes_open = 1)
                  REFERENCES token_scopes_open (id) DEFERRABLE INITIALLY DEFERRED,
    CHECK (expires_at > created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
) STRICT;

CREATE INDEX tokens_by_owner ON tokens (owner_id);

-- An INSERT OR REPLACE would delete the old row without a delete trigger
-- (https://www.sqlite.org/lang_conflict.html), so an insert with a used id or secret stops here.
CREATE TRIGGER tokens_never_replaced BEFORE INSERT ON tokens
WHEN EXISTS (SELECT 1 FROM tokens t WHERE t.id = NEW.id OR t.secret_sha256 = NEW.secret_sha256)
BEGIN
    SELECT RAISE(ABORT, 'a token is never replaced');
END;

CREATE TRIGGER tokens_fixed BEFORE UPDATE OF id, kind, name, owner_id, secret_sha256, created_by, created_at,
    expires_at, rotated_from ON tokens
BEGIN
    SELECT RAISE(ABORT, 'a token never changes; only its revocation is written');
END;

CREATE TRIGGER tokens_revocation_final BEFORE UPDATE OF revoked_at ON tokens
WHEN OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
BEGIN
    SELECT RAISE(ABORT, 'a revocation is written once and never undone');
END;

CREATE TRIGGER tokens_scopes_close BEFORE UPDATE OF scopes_open ON tokens
WHEN NEW.scopes_open IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'the scopes of a token are closed when it is created and never open again');
END;

CREATE TRIGGER tokens_never_deleted BEFORE DELETE ON tokens
BEGIN
    SELECT RAISE(ABORT, 'a token is never deleted; revoke it');
END;

-- Agreed state. No token holds users.write, tokens.write, or auth.write, so those scopes are not in the list.
CREATE TABLE token_scopes (
    token_id TEXT NOT NULL REFERENCES tokens (id),
    scope    TEXT NOT NULL CHECK (scope IN ('pull', 'packages.read', 'exemptions.request', 'exemptions.approve',
                                            'packages.block', 'packages.release', 'policy.write', 'audit.read',
                                            'status.read', 'metrics.read', 'quarantine.read', 'quarantine.write',
                                            'mirrors.write', 'cache.write')),
    PRIMARY KEY (token_id, scope)
) STRICT;

-- A pull token has only the scope pull, and an API token never has it. A machine token cannot approve an exemption
-- or release a reported version, because both are a person's decision.
CREATE TRIGGER token_scopes_fit BEFORE INSERT ON token_scopes
WHEN NOT EXISTS (SELECT 1 FROM tokens t
                 WHERE t.id = NEW.token_id
                   AND ((t.kind = 'pull' AND NEW.scope = 'pull')
                        OR (t.kind = 'api' AND NEW.scope <> 'pull'
                            AND (t.owner_id IS NOT NULL
                                 OR NEW.scope NOT IN ('exemptions.approve', 'packages.release')))))
BEGIN
    SELECT RAISE(ABORT, 'the scope does not fit the kind and the owner of the token');
END;

-- A scope is written only in the transaction that creates its token, so no later change widens a token.
CREATE TRIGGER token_scopes_at_creation BEFORE INSERT ON token_scopes
WHEN NOT EXISTS (SELECT 1 FROM tokens t WHERE t.id = NEW.token_id AND t.scopes_open IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'the scopes of a token are written only when the token is created');
END;

CREATE TRIGGER token_scopes_fixed BEFORE UPDATE ON token_scopes
BEGIN
    SELECT RAISE(ABORT, 'the scopes of a token never change');
END;

CREATE TRIGGER token_scopes_never_deleted BEFORE DELETE ON token_scopes
BEGIN
    SELECT RAISE(ABORT, 'the scopes of a token never change');
END;

-- A session is stored as the SHA-256 of its id, never the id, and is bound to the port whose login created it.
CREATE TABLE sessions (
    id_sha256  BLOB    PRIMARY KEY CHECK (length(id_sha256) = 32),
    user_id    INTEGER NOT NULL REFERENCES users (id),
    port       TEXT    NOT NULL CHECK (port IN ('user', 'admin')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    CHECK (expires_at > created_at)
) STRICT;

CREATE INDEX sessions_by_user ON sessions (user_id);

-- An INSERT OR REPLACE would move a session to another user or port.
CREATE TRIGGER sessions_never_replaced BEFORE INSERT ON sessions
WHEN EXISTS (SELECT 1 FROM sessions s WHERE s.id_sha256 = NEW.id_sha256)
BEGIN
    SELECT RAISE(ABORT, 'a session is never replaced; a login makes a new one');
END;

CREATE TRIGGER sessions_fixed BEFORE UPDATE ON sessions
BEGIN
    SELECT RAISE(ABORT, 'a session never changes; a login makes a new one');
END;

-- Node state. The last request of a session on this node, for the idle timeout.
CREATE TABLE session_last_seen (
    id_sha256    BLOB    PRIMARY KEY REFERENCES sessions (id_sha256) ON DELETE CASCADE,
    last_seen_at INTEGER NOT NULL
) STRICT;
