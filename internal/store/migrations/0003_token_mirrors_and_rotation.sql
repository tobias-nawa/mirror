-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- Tokens limited to named mirrors, the scope alerts.write, a rotation that leaves revocation free, and the password
-- that an admin sets for a user (docs/concepts/05-roles-and-auth.md).

-- token_scopes gets the scope alerts.write. SQLite cannot change a CHECK constraint, so the table is built again
-- (https://www.sqlite.org/lang_altertable.html#otheralter). Dropping a table fires no trigger, and its triggers go
-- with it; they are made again below with the same names.
CREATE TABLE token_scopes_new (
    token_id TEXT NOT NULL REFERENCES tokens (id),
    scope    TEXT NOT NULL CHECK (scope IN ('pull', 'packages.read', 'exemptions.request', 'exemptions.approve',
                                            'packages.block', 'packages.release', 'policy.write', 'alerts.write',
                                            'audit.read', 'status.read', 'metrics.read', 'quarantine.read',
                                            'quarantine.write', 'mirrors.write', 'cache.write')),
    PRIMARY KEY (token_id, scope)
) STRICT;

INSERT INTO token_scopes_new (token_id, scope) SELECT token_id, scope FROM token_scopes;

DROP TABLE token_scopes;

ALTER TABLE token_scopes_new RENAME TO token_scopes;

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

-- Agreed state. The mirrors a pull token is limited to; a pull token without a row here works on every mirror. A
-- name has the form of a mirror name of the config file: 1 to 63 characters a to z, 0 to 9, and -, not at the start
-- or end. Like the scopes, the mirrors are written only in the transaction that creates the token.
CREATE TABLE token_mirrors (
    token_id TEXT NOT NULL REFERENCES tokens (id),
    mirror   TEXT NOT NULL CHECK (length(mirror) BETWEEN 1 AND 63 AND NOT mirror GLOB '*[^a-z0-9-]*'
                                  AND mirror NOT GLOB '-*' AND mirror NOT GLOB '*-'),
    PRIMARY KEY (token_id, mirror)
) STRICT;

CREATE TRIGGER token_mirrors_fit BEFORE INSERT ON token_mirrors
WHEN NOT EXISTS (SELECT 1 FROM tokens t WHERE t.id = NEW.token_id AND t.kind = 'pull')
BEGIN
    SELECT RAISE(ABORT, 'only a pull token is limited to mirrors');
END;

CREATE TRIGGER token_mirrors_at_creation BEFORE INSERT ON token_mirrors
WHEN NOT EXISTS (SELECT 1 FROM tokens t WHERE t.id = NEW.token_id AND t.scopes_open IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'the mirrors of a token are written only when the token is created');
END;

CREATE TRIGGER token_mirrors_fixed BEFORE UPDATE ON token_mirrors
BEGIN
    SELECT RAISE(ABORT, 'the mirrors of a token never change');
END;

CREATE TRIGGER token_mirrors_never_deleted BEFORE DELETE ON token_mirrors
BEGIN
    SELECT RAISE(ABORT, 'the mirrors of a token never change');
END;

-- A rotation names the successor and the end of the overlap, once, apart from the revocation: a token in its overlap
-- can still be revoked at once.
ALTER TABLE tokens ADD COLUMN replaced_by TEXT REFERENCES tokens (id);
ALTER TABLE tokens ADD COLUMN grace_until INTEGER;

CREATE UNIQUE INDEX tokens_replaced_once ON tokens (replaced_by) WHERE replaced_by IS NOT NULL;

CREATE TRIGGER tokens_rotation_final BEFORE UPDATE OF replaced_by, grace_until ON tokens
WHEN OLD.replaced_by IS NOT NULL OR OLD.grace_until IS NOT NULL OR NEW.replaced_by IS NULL
     OR NEW.grace_until IS NULL OR NEW.grace_until < OLD.created_at OR NEW.replaced_by = OLD.id
BEGIN
    SELECT RAISE(ABORT, 'a rotation is written once, with its successor and the end of the overlap');
END;

-- A new token is not rotated yet.
CREATE TRIGGER tokens_not_rotated_at_creation BEFORE INSERT ON tokens
WHEN NEW.replaced_by IS NOT NULL OR NEW.grace_until IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'a new token is not rotated');
END;

-- 1: an admin set the password, and the user has to change it at the next login. Only a local account has it; the
-- user's own change clears it.
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0
    CHECK (must_change_password IN (0, 1));

CREATE TRIGGER users_must_change_local BEFORE UPDATE OF must_change_password ON users
WHEN NEW.must_change_password = 1 AND NEW.kind <> 'local'
BEGIN
    SELECT RAISE(ABORT, 'only a local account changes a password that an admin set');
END;

CREATE TRIGGER users_must_change_local_insert BEFORE INSERT ON users
WHEN NEW.must_change_password = 1 AND NEW.kind <> 'local'
BEGIN
    SELECT RAISE(ABORT, 'only a local account changes a password that an admin set');
END;

-- The break-glass admin owns and creates no token: the account is for an emergency session of at most 1 hour, and a
-- token would outlive the rotation of its secret. created_by names a user as user:<id>.
CREATE TRIGGER tokens_not_break_glass BEFORE INSERT ON tokens
WHEN EXISTS (SELECT 1 FROM users u
             WHERE u.kind = 'break-glass' AND (u.id = NEW.owner_id OR NEW.created_by = 'user:' || u.id))
BEGIN
    SELECT RAISE(ABORT, 'the break-glass admin owns and creates no token');
END;
