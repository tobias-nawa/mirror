-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- The alert state (docs/concepts/12-alerts-and-metrics.md, "Where the state is kept"; decision 0051).
--
-- An alert is raised, seen again, and ended once: by a clear, or by the acknowledgment of a person. An ended alert
-- never changes, and only an ended alert is deleted, after alerts.keep_ended. The audit log keeps every event.

INSERT INTO audit_kinds (kind) VALUES ('alert.clear'), ('alert.raise');

CREATE TABLE alerts (
    -- 24 hex digits from 12 random bytes.
    id               TEXT    PRIMARY KEY CHECK (length(id) = 24 AND NOT id GLOB '*[^0-9a-f]*'),
    kind             TEXT    NOT NULL CHECK (length(kind) BETWEEN 1 AND 64 AND NOT kind GLOB '*[^a-z0-9-]*'),
    severity         TEXT    NOT NULL CHECK (severity IN ('critical', 'warning', 'info')),
    scope            TEXT    NOT NULL CHECK (scope IN ('node', 'cluster')),
    node             TEXT    NOT NULL CHECK (length(node) BETWEEN 1 AND 64),
    -- The SHA-256 of the kind and the full values of the key fields of the subject.
    subject_key      BLOB    NOT NULL CHECK (length(subject_key) = 32),
    -- A JSON object of the fields, each cut to 200 bytes.
    subject          TEXT    NOT NULL CHECK (json_valid(subject) AND length(CAST(subject AS BLOB)) <= 4096),
    count            INTEGER NOT NULL CHECK (count >= 1),
    raised_at        INTEGER NOT NULL,
    last_seen_at     INTEGER NOT NULL CHECK (last_seen_at >= raised_at),
    state            TEXT    NOT NULL CHECK (state IN ('active', 'acknowledged', 'cleared')),
    ended_at         INTEGER CHECK (ended_at >= raised_at),
    -- The person who acknowledged, user:<id> or local:<name>, and the note, at most 1,000 bytes. A token never
    -- acknowledges (decision 0051).
    acknowledged_by  TEXT    CHECK (length(acknowledged_by) BETWEEN 1 AND 300
                                    AND (acknowledged_by GLOB 'user:?*' OR acknowledged_by GLOB 'local:?*')),
    note             TEXT    CHECK (length(CAST(note AS BLOB)) BETWEEN 1 AND 1000),
    raise_entry_node TEXT    CHECK (length(raise_entry_node) BETWEEN 1 AND 64),
    raise_entry_seq  INTEGER CHECK (raise_entry_seq >= 1),
    CHECK ((state = 'active') = (ended_at IS NULL)),
    CHECK ((state = 'acknowledged') = (acknowledged_by IS NOT NULL)),
    CHECK ((acknowledged_by IS NULL) = (note IS NULL)),
    CHECK ((raise_entry_node IS NULL) = (raise_entry_seq IS NULL))
) STRICT;

-- One alert is active per key. break-glass-login on the admin port folds nothing: each login there is an alert of
-- its own. On another port its tries fold into one alert of the port, as the code of the alerts ensures.
CREATE UNIQUE INDEX alerts_one_active ON alerts (subject_key) WHERE state = 'active' AND kind <> 'break-glass-login';
CREATE INDEX alerts_by_kind ON alerts (kind, state);
CREATE INDEX alerts_by_time ON alerts (raised_at, id);

CREATE TRIGGER alerts_never_replaced BEFORE INSERT ON alerts
WHEN EXISTS (SELECT 1 FROM alerts a WHERE a.id = NEW.id) OR NEW.state <> 'active' OR NEW.count <> 1
BEGIN
    SELECT RAISE(ABORT, 'an alert is never replaced, and it starts active with one event');
END;

-- An active alert counts its events and only goes up in severity; it ends once, and then never changes.
CREATE TRIGGER alerts_fixed BEFORE UPDATE ON alerts
WHEN OLD.state <> 'active' OR NEW.id <> OLD.id OR NEW.kind <> OLD.kind OR NEW.scope <> OLD.scope
    OR NEW.node <> OLD.node OR NEW.subject_key <> OLD.subject_key OR NEW.subject <> OLD.subject
    OR NEW.raised_at <> OLD.raised_at OR NEW.count < OLD.count OR NEW.last_seen_at < OLD.last_seen_at
    OR NEW.raise_entry_node IS NOT OLD.raise_entry_node OR NEW.raise_entry_seq IS NOT OLD.raise_entry_seq
    OR (CASE NEW.severity WHEN 'critical' THEN 3 WHEN 'warning' THEN 2 ELSE 1 END)
        < (CASE OLD.severity WHEN 'critical' THEN 3 WHEN 'warning' THEN 2 ELSE 1 END)
BEGIN
    SELECT RAISE(ABORT, 'an alert only counts events and goes up in severity until it ends, and then never changes');
END;

CREATE TRIGGER alerts_kept_while_active BEFORE DELETE ON alerts
WHEN OLD.state = 'active'
BEGIN
    SELECT RAISE(ABORT, 'an active alert is never deleted');
END;

-- The audit log entries of the first 100 events of an alert.
CREATE TABLE alert_events (
    alert_id         TEXT    NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    audit_entry_node TEXT    NOT NULL CHECK (length(audit_entry_node) BETWEEN 1 AND 64),
    audit_entry_seq  INTEGER NOT NULL CHECK (audit_entry_seq >= 1),
    PRIMARY KEY (alert_id, audit_entry_node, audit_entry_seq)
) STRICT;

CREATE TRIGGER alert_events_at_most_100 BEFORE INSERT ON alert_events
WHEN (SELECT count(*) FROM alert_events e WHERE e.alert_id = NEW.alert_id) >= 100
BEGIN
    SELECT RAISE(ABORT, 'an alert links at most 100 events');
END;

CREATE TRIGGER alert_events_fixed BEFORE UPDATE ON alert_events
BEGIN
    SELECT RAISE(ABORT, 'the events of an alert never change');
END;

CREATE TRIGGER alert_events_kept BEFORE DELETE ON alert_events
WHEN (SELECT a.state FROM alerts a WHERE a.id = OLD.alert_id) = 'active'
BEGIN
    SELECT RAISE(ABORT, 'the events of an active alert are never deleted');
END;

-- The principals whose own action caused an event of the alert, each once: user:<id> or local:<name>. The links
-- stop at 100 events, and the check of an acknowledgment looks at every event (decision 0051), so the causes are
-- kept apart from the links. A principal is a person or an operator, so the list is bounded by the accounts.
CREATE TABLE alert_causes (
    alert_id TEXT NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    actor    TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 300
                                  AND (actor GLOB 'user:?*' OR actor GLOB 'local:?*')),
    PRIMARY KEY (alert_id, actor)
) STRICT;

CREATE TRIGGER alert_causes_fixed BEFORE UPDATE ON alert_causes
BEGIN
    SELECT RAISE(ABORT, 'the causes of an alert never change');
END;

-- A deleted cause would let its principal acknowledge an alert of its own action.
CREATE TRIGGER alert_causes_kept BEFORE DELETE ON alert_causes
WHEN (SELECT a.state FROM alerts a WHERE a.id = OLD.alert_id) = 'active'
BEGIN
    SELECT RAISE(ABORT, 'the causes of an active alert are never deleted');
END;
