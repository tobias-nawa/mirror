-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- A removed mirror takes its limits of pull tokens with it (docs/concepts/05-roles-and-auth.md; docs/concepts/
-- 09-storage-and-cache.md, "A removed mirror"). A row of token_mirrors is deleted only in that removal, and only when
-- the token keeps another mirror or is revoked: a pull token whose last mirror goes is revoked in the same
-- transaction, before its row, so it never works on every mirror. Every other rule of the table stays.

DROP TRIGGER token_mirrors_never_deleted;

CREATE TRIGGER token_mirrors_never_unlimited BEFORE DELETE ON token_mirrors
WHEN (SELECT t.revoked_at FROM tokens t WHERE t.id = OLD.token_id) IS NULL
    AND NOT EXISTS (SELECT 1 FROM token_mirrors m WHERE m.token_id = OLD.token_id AND m.mirror <> OLD.mirror)
BEGIN
    SELECT RAISE(ABORT, 'the last mirror of a pull token goes only with the token revoked');
END;
