-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The pins, the private namespaces, and the settings of the admin API (docs/concepts/08-api.md, "Changes";
-- docs/concepts/07-configuration.md, "Which value wins"; docs/concepts/09-storage-and-cache.md, "Pins").
--
-- The table pins is built again. AUTOINCREMENT keeps the id of a removed pin from being given to a later one, so an
-- id in the audit log names one pin forever. type is the package type of the mirror when the pin was added, so a
-- pin is never read by the rules of another package type. No earlier schema version had a writer for this table; a
-- row from one has no known type, and the copy refuses it by the name of the constraint, so the upgrade stops with that name
-- instead of guessing.

CREATE TABLE pins_rebuilt (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    mirror    TEXT    NOT NULL CHECK (mirror <> ''),
    type      TEXT    NOT NULL CONSTRAINT pin_has_package_type
                      CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm', 'apt', 'apk',
                                      'pacman')),
    package   TEXT    NOT NULL CHECK (package <> '' AND instr(package, '*') = 0),
    -- NULL: every version of the package.
    version   TEXT    CHECK (version <> ''),
    pinned_by TEXT    NOT NULL CHECK (pinned_by <> ''),
    pinned_at INTEGER NOT NULL
) STRICT;

INSERT INTO pins_rebuilt (id, mirror, type, package, version, pinned_by, pinned_at)
SELECT id, mirror, '', package, version, pinned_by, pinned_at
FROM pins;

DROP TABLE pins;
ALTER TABLE pins_rebuilt RENAME TO pins;
CREATE UNIQUE INDEX pins_once ON pins (mirror, package, ifnull(version, ''));

-- A pin is added and removed, never edited, so the audit log names every pin that was ever in force. An INSERT OR
-- REPLACE would change a pin in place, so an insert with the id or the key of a pin that exists is refused as well.
-- The limits are those of the schema of the API: a mirror name of 63 bytes, a name of 1024, a version of 256, and
-- 10000 pins on one mirror, the bound of the lists of entries (docs/concepts/08-api.md, "Limits").
CREATE TRIGGER pins_never_replaced BEFORE INSERT ON pins
WHEN EXISTS (SELECT 1 FROM pins p
             WHERE p.id = NEW.id OR (p.mirror = NEW.mirror AND p.package = NEW.package
                                     AND ifnull(p.version, '') = ifnull(NEW.version, '')))
BEGIN
    SELECT RAISE(ABORT, 'a pin is never replaced');
END;

CREATE TRIGGER pins_never_changed BEFORE UPDATE ON pins
BEGIN
    SELECT RAISE(ABORT, 'a pin is never changed; remove it and add another');
END;

CREATE TRIGGER pins_fit BEFORE INSERT ON pins
WHEN length(CAST(NEW.mirror AS BLOB)) > 63 OR length(CAST(NEW.package AS BLOB)) > 1024
    OR length(CAST(NEW.version AS BLOB)) > 256
    OR (SELECT count(*) FROM pins p WHERE p.mirror = NEW.mirror) >= 10000
BEGIN
    SELECT RAISE(ABORT, 'a pin is longer than the API allows, or its mirror holds 10000 pins');
END;

-- Agreed state. A private namespace of a package type that the admin API declared: an exact name, or a prefix that
-- ends in '*' (types.<type>.private_namespaces). It adds to the namespaces of the config file, and the settings in
-- force are built again from both.
CREATE TABLE private_namespaces (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    type       TEXT    NOT NULL CHECK (type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm', 'apt',
                                                'apk', 'pacman')),
    namespace  TEXT    NOT NULL CHECK (namespace <> '' AND instr(namespace, '*') IN (0, length(namespace))),
    created_by TEXT    NOT NULL CHECK (created_by <> ''),
    created_at INTEGER NOT NULL,
    UNIQUE (type, namespace)
) STRICT;

CREATE TRIGGER private_namespaces_never_replaced BEFORE INSERT ON private_namespaces
WHEN EXISTS (SELECT 1 FROM private_namespaces n
             WHERE n.id = NEW.id OR (n.type = NEW.type AND n.namespace = NEW.namespace))
BEGIN
    SELECT RAISE(ABORT, 'a private namespace is never replaced');
END;

CREATE TRIGGER private_namespaces_never_changed BEFORE UPDATE ON private_namespaces
BEGIN
    SELECT RAISE(ABORT, 'a private namespace is never changed; remove it and add another');
END;

-- 300 bytes is the maxLength of PrivateNamespaceCreate in api/openapi.yaml.
CREATE TRIGGER private_namespaces_fit BEFORE INSERT ON private_namespaces
WHEN length(CAST(NEW.namespace AS BLOB)) > 300
    OR (SELECT count(*) FROM private_namespaces n WHERE n.type = NEW.type) >= 10000
BEGIN
    SELECT RAISE(ABORT, 'a private namespace is longer than the API allows, or its package type holds 10000');
END;

-- A namespace is checked before the upstream is asked (docs/concepts/04-policy-model.md, check 1): every insert and
-- delete counts the changes of the database part of the policy up, as an entry does.
CREATE TRIGGER private_namespaces_count_insert AFTER INSERT ON private_namespaces
BEGIN
    UPDATE policy_entry_changes SET n = n + 1;
END;

CREATE TRIGGER private_namespaces_count_delete AFTER DELETE ON private_namespaces
BEGIN
    UPDATE policy_entry_changes SET n = n + 1;
END;

-- A setting has the limits of SettingsPatch in api/openapi.yaml: a key path of 400 bytes, and a value that fits the
-- body of one request. 10000 settings bound what every start and every change reads.
-- The package type of the mirror that a setting of one mirror (a key under mirrors.<name>.) was saved for. A
-- setting is applied only to a mirror of that name and type, so a mirror that comes back with another package type
-- does not get the settings of the old one (docs/concepts/07-configuration.md, "Which value wins").
ALTER TABLE settings ADD COLUMN mirror_type TEXT
    CHECK (mirror_type IN ('go', 'pypi', 'npm', 'oci', 'cargo', 'maven', 'nuget', 'rpm', 'apt', 'apk', 'pacman'));


CREATE TRIGGER settings_mirror_type_insert BEFORE INSERT ON settings
WHEN (NEW.key GLOB 'mirrors.*') <> (NEW.mirror_type IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'a setting of a mirror names the package type of the mirror, and no other setting does');
END;

CREATE TRIGGER settings_mirror_type_update BEFORE UPDATE ON settings
WHEN (NEW.key GLOB 'mirrors.*') <> (NEW.mirror_type IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'a setting of a mirror names the package type of the mirror, and no other setting does');
END;

-- Before this version, the only rows under mirrors. are those of the mirrors added through the API, each with its
-- row mirrors.<name>.type, whose JSON string is the package type. A row without that type, or with a type that is
-- not one, fails the check of the column or the trigger above, so the upgrade stops instead of guessing.
UPDATE settings SET mirror_type = (
    SELECT json_extract(t.value, '$') FROM settings t
    WHERE t.key = 'mirrors.' || substr(settings.key, 9, instr(substr(settings.key, 9), '.') - 1) || '.type')
WHERE key GLOB 'mirrors.*';

CREATE TRIGGER settings_fit_insert BEFORE INSERT ON settings
WHEN length(CAST(NEW.key AS BLOB)) > 400 OR length(CAST(NEW.value AS BLOB)) > 65536
    OR length(CAST(NEW.reason AS BLOB)) > 4096 OR length(CAST(NEW.owner AS BLOB)) > 4096
    OR (SELECT count(*) FROM settings s WHERE s.key <> NEW.key) >= 10000
BEGIN
    SELECT RAISE(ABORT, 'a setting is longer than the API allows, or the database holds 10000 settings');
END;

CREATE TRIGGER settings_fit_update BEFORE UPDATE ON settings
WHEN length(CAST(NEW.key AS BLOB)) > 400 OR length(CAST(NEW.value AS BLOB)) > 65536
    OR length(CAST(NEW.reason AS BLOB)) > 4096 OR length(CAST(NEW.owner AS BLOB)) > 4096
BEGIN
    SELECT RAISE(ABORT, 'a setting is longer than the API allows');
END;

-- createPrivateNamespace and deletePrivateNamespace write their own kinds (docs/concepts/08-api.md, "Audit log
-- entries").
INSERT INTO audit_kinds (kind) VALUES ('namespace.add'), ('namespace.remove');
