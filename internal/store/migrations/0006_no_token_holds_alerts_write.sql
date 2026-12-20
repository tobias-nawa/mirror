-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- No token holds alerts.write: an alert is acknowledged by a person, so a leaked token cannot silence the alert of
-- its own use (decision 0051). The CHECK of token_scopes refuses users.write, tokens.write, and auth.write. A trigger
-- refuses alerts.write, because building token_scopes again with a shorter list would fail on a row that an older
-- build wrote; internal/auth refuses such a token whole when it is used.
CREATE TRIGGER token_scopes_no_alerts_write BEFORE INSERT ON token_scopes
WHEN NEW.scope = 'alerts.write'
BEGIN
    SELECT RAISE(ABORT, 'no token holds alerts.write; an alert is acknowledged by a person');
END;
