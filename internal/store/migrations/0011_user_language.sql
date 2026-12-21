-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- A user's language choice for the web UIs (decision 0067; docs/concepts/13-languages.md, "A user's choice").
--
-- The table user_languages holds one row per language of the web UIs and works like audit_kinds: a row is inserted
-- once and never changed or deleted, so a stored choice always names a known language. A new language is one INSERT
-- in a new migration. The tag is lower case with no region subtag; internal/i18n holds the same list.
CREATE TABLE user_languages (
    tag TEXT PRIMARY KEY CHECK (length(tag) BETWEEN 2 AND 8 AND NOT tag GLOB '*[^a-z]*')
) STRICT;

INSERT INTO user_languages (tag) VALUES
    ('de'),
    ('en');

CREATE TRIGGER user_languages_never_replaced BEFORE INSERT ON user_languages
WHEN EXISTS (SELECT 1 FROM user_languages l WHERE l.tag = NEW.tag)
BEGIN
    SELECT RAISE(ABORT, 'a user language is never replaced');
END;

CREATE TRIGGER user_languages_never_changed BEFORE UPDATE ON user_languages
BEGIN
    SELECT RAISE(ABORT, 'a user language is never changed');
END;

CREATE TRIGGER user_languages_never_deleted BEFORE DELETE ON user_languages
BEGIN
    SELECT RAISE(ABORT, 'a user language is never deleted');
END;

-- NULL means "browser": the header Accept-Language decides. SQLite adds a column with a foreign key only when its
-- default is NULL (https://www.sqlite.org/lang_altertable.html#alter_table_add_column).
ALTER TABLE users ADD COLUMN language TEXT REFERENCES user_languages (tag);

-- A change of the language is a command of its own with this audit log kind, so a reader of the audit log can
-- filter it out of the changes of roles and accounts.
INSERT INTO audit_kinds (kind) VALUES ('user.language');
