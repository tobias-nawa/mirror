-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The read scopes settings.read, users.read, and tokens.read: a script reads the settings, the users, and the tokens
-- without a right to change them (decisions 0063 and 0064).

-- SQLite cannot change a CHECK constraint, so token_scopes is built again with the longer list
-- (https://www.sqlite.org/lang_altertable.html#otheralter). alerts.write stays in the list for the rows an older build
-- wrote; the trigger token_scopes_no_alerts_write refuses a new one. Dropping a table fires no trigger, and its
-- triggers go with it; they are made again below with the same names and the same text.
CREATE TABLE token_scopes_new (
    token_id TEXT NOT NULL REFERENCES tokens (id),
    scope    TEXT NOT NULL CHECK (scope IN ('pull', 'packages.read', 'exemptions.request', 'exemptions.approve',
                                            'packages.block', 'packages.release', 'policy.write', 'alerts.write',
                                            'audit.read', 'status.read', 'settings.read', 'metrics.read',
                                            'quarantine.read', 'quarantine.write', 'mirrors.write', 'cache.write',
                                            'users.read', 'tokens.read')),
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

-- No token holds alerts.write (decision 0051); see migration 0006.
CREATE TRIGGER token_scopes_no_alerts_write BEFORE INSERT ON token_scopes
WHEN NEW.scope = 'alerts.write'
BEGIN
    SELECT RAISE(ABORT, 'no token holds alerts.write; an alert is acknowledged by a person');
END;
