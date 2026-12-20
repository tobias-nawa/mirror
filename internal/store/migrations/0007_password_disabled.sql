-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- 1: the password of a local account, or the secret of the break-glass admin, is disabled after 100 failed logins in
-- a row, until an admin sets a new one (docs/concepts/05-roles-and-auth.md, "Local accounts"; decision 0061). A new
-- password hash clears it. An OIDC user has no password in mirror, so it never has the mark.
ALTER TABLE users ADD COLUMN password_disabled INTEGER NOT NULL DEFAULT 0
    CHECK (password_disabled IN (0, 1));

-- A change of kind fires it too, so a disabled password never stays on a user that became an OIDC user.
CREATE TRIGGER users_password_disabled_local BEFORE UPDATE OF password_disabled, kind ON users
WHEN NEW.password_disabled = 1 AND NEW.kind = 'oidc'
BEGIN
    SELECT RAISE(ABORT, 'an OIDC user has no password in mirror to disable');
END;

CREATE TRIGGER users_password_disabled_insert BEFORE INSERT ON users
WHEN NEW.password_disabled = 1
BEGIN
    SELECT RAISE(ABORT, 'a new user has a password that works');
END;
