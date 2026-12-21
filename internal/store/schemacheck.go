// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrSchemaDamaged means a trigger that keeps a record from change is missing from the database. Every connection
// can drop a trigger, so Open checks that they are all there before it serves anything.
var ErrSchemaDamaged = errors.New("the schema of the database is damaged")

// guardTriggers are the triggers that make records put-once or keep columns fixed, by name, with their table. A
// migration that renames one changes this list in the same pull request.
var guardTriggers = [][2]string{
	{"schema_migrations_forward", "schema_migrations"},
	{"schema_migrations_never_changed", "schema_migrations"},
	{"schema_migrations_never_deleted", "schema_migrations"},
	{"hash_records_never_replaced", "hash_records"},
	{"hash_records_never_changed", "hash_records"},
	{"hash_records_never_deleted", "hash_records"},
	{"mirror_hash_records_never_replaced", "mirror_hash_records"},
	{"mirror_hash_records_never_changed", "mirror_hash_records"},
	{"mirror_hash_records_never_deleted", "mirror_hash_records"},
	{"publish_times_never_replaced", "publish_times"},
	{"publish_times_never_changed", "publish_times"},
	{"publish_times_never_deleted", "publish_times"},
	{"mirror_publish_times_never_replaced", "mirror_publish_times"},
	{"mirror_publish_times_never_changed", "mirror_publish_times"},
	{"mirror_publish_times_never_deleted", "mirror_publish_times"},
	{"mirror_version_sights_never_replaced", "mirror_version_sights"},
	{"mirror_version_sights_never_changed", "mirror_version_sights"},
	{"mirror_version_sights_never_deleted", "mirror_version_sights"},
	{"token_scopes_open_stays_empty", "token_scopes_open"},
	{"tokens_never_replaced", "tokens"},
	{"tokens_fixed", "tokens"},
	{"tokens_revocation_final", "tokens"},
	{"tokens_scopes_close", "tokens"},
	{"tokens_never_deleted", "tokens"},
	{"token_scopes_fit", "token_scopes"},
	{"token_scopes_at_creation", "token_scopes"},
	{"token_scopes_fixed", "token_scopes"},
	{"token_scopes_never_deleted", "token_scopes"},
	{"sessions_never_replaced", "sessions"},
	{"sessions_fixed", "sessions"},
	{"audit_kinds_never_replaced", "audit_kinds"},
	{"audit_kinds_never_changed", "audit_kinds"},
	{"audit_kinds_never_deleted", "audit_kinds"},
	{"audit_log_never_replaced", "audit_log"},
	{"audit_log_in_order", "audit_log"},
	{"audit_log_chain", "audit_log"},
	{"audit_log_never_changed", "audit_log"},
	{"audit_log_never_deleted", "audit_log"},
	{"token_mirrors_fit", "token_mirrors"},
	{"token_mirrors_at_creation", "token_mirrors"},
	{"token_mirrors_fixed", "token_mirrors"},
	{"token_mirrors_never_unlimited", "token_mirrors"},
	{"tokens_rotation_final", "tokens"},
	{"tokens_not_rotated_at_creation", "tokens"},
	{"tokens_not_break_glass", "tokens"},
	{"users_must_change_local", "users"},
	{"users_must_change_local_insert", "users"},
	{"users_password_disabled_local", "users"},
	{"users_password_disabled_insert", "users"},
	{"sumdb_latest_never_replaced", "sumdb_latest"},
	{"sumdb_latest_forward", "sumdb_latest"},
	{"sumdb_latest_never_deleted", "sumdb_latest"},
	{"token_scopes_no_alerts_write", "token_scopes"},
	{"deny_entries_never_replaced", "deny_entries"},
	{"deny_entries_never_changed", "deny_entries"},
	{"deny_entries_fit", "deny_entries"},
	{"allow_entries_never_replaced", "allow_entries"},
	{"allow_entries_never_changed", "allow_entries"},
	{"allow_entries_fit", "allow_entries"},
	{"policy_entry_changes_once", "policy_entry_changes"},
	{"policy_entry_changes_forward", "policy_entry_changes"},
	{"policy_entry_changes_never_deleted", "policy_entry_changes"},
	{"exemptions_never_replaced", "exemptions"},
	{"exemptions_only_shortened", "exemptions"},
	{"exemptions_fit", "exemptions"},
	{"exemptions_count_insert", "exemptions"},
	{"exemptions_count_update", "exemptions"},
	{"exemptions_count_delete", "exemptions"},
	{"exemption_requests_never_replaced", "exemption_requests"},
	{"exemption_requests_decided_once", "exemption_requests"},
	{"exemption_requests_never_deleted", "exemption_requests"},
	{"exemption_requests_fit", "exemption_requests"},
	{"exemption_requests_rejection_fits", "exemption_requests"},
	{"deny_entries_count_insert", "deny_entries"},
	{"deny_entries_count_delete", "deny_entries"},
	{"allow_entries_count_insert", "allow_entries"},
	{"allow_entries_count_delete", "allow_entries"},
	{"alerts_never_replaced", "alerts"},
	{"alerts_fixed", "alerts"},
	{"alerts_kept_while_active", "alerts"},
	{"alert_events_at_most_100", "alert_events"},
	{"alert_events_fixed", "alert_events"},
	{"alert_events_kept", "alert_events"},
	{"alert_causes_fixed", "alert_causes"},
	{"alert_causes_kept", "alert_causes"},
	{"pins_never_replaced", "pins"},
	{"pins_never_changed", "pins"},
	{"pins_fit", "pins"},
	{"private_namespaces_never_replaced", "private_namespaces"},
	{"private_namespaces_never_changed", "private_namespaces"},
	{"private_namespaces_fit", "private_namespaces"},
	{"private_namespaces_count_insert", "private_namespaces"},
	{"private_namespaces_count_delete", "private_namespaces"},
	{"settings_fit_insert", "settings"},
	{"settings_fit_update", "settings"},
	{"settings_mirror_type_insert", "settings"},
	{"settings_mirror_type_update", "settings"},
	{"user_languages_never_replaced", "user_languages"},
	{"user_languages_never_changed", "user_languages"},
	{"user_languages_never_deleted", "user_languages"},
}

// checkGuards refuses a database in which a trigger of guardTriggers is missing, sits on another table, or has
// another text than the migration that created it: a trigger of the same name with "WHEN 0" guards nothing. It names
// every such trigger, so the operator can compare with a backup.
func (s *Store) checkGuards(ctx context.Context, ms []migration) error {
	want := guardSQL(ms)
	rows, err := s.db.QueryContext(ctx, "SELECT name, tbl_name, sql FROM sqlite_schema WHERE type = 'trigger'")
	if err != nil {
		return fmt.Errorf("database file %s: read the triggers: %w", s.name, err)
	}
	defer rows.Close()
	found := map[[2]string]string{}
	for rows.Next() {
		var t [2]string
		var text string
		if err := rows.Scan(&t[0], &t[1], &text); err != nil {
			return fmt.Errorf("database file %s: read the triggers: %w", s.name, err)
		}
		found[t] = normalizeSQL(text)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("database file %s: read the triggers: %w", s.name, err)
	}
	var missing, changed []string
	for _, t := range guardTriggers {
		text, ok := found[t]
		switch {
		case !ok:
			missing = append(missing, t[0])
		case text != want[t[0]]:
			changed = append(changed, t[0])
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("database file %s: the triggers %s are missing: %w; restore a backup",
			s.name, strings.Join(missing, ", "), ErrSchemaDamaged)
	}
	if len(changed) > 0 {
		return fmt.Errorf("database file %s: the triggers %s differ from the migrations: %w; restore a backup",
			s.name, strings.Join(changed, ", "), ErrSchemaDamaged)
	}
	return nil
}

// guardSQL returns the text of each trigger that the runner and the migrations ms create, by name, as normalizeSQL
// gives it. A later migration that creates a trigger again wins.
func guardSQL(ms []migration) map[string]string {
	texts := []string{migrationsTable}
	for _, m := range ms {
		texts = append(texts, m.sql)
	}
	out := map[string]string{}
	for _, text := range texts {
		for _, stmt := range createTriggers(text) {
			stmt = normalizeSQL(stmt)
			if f := strings.Fields(strings.TrimPrefix(stmt, "CREATE TRIGGER ")); len(f) > 0 {
				out[f[0]] = stmt
			}
		}
	}
	return out
}

// createTriggers returns each CREATE TRIGGER statement of text without its final semicolon, as SQLite stores it in
// sqlite_schema (https://www.sqlite.org/schematab.html). The body of a trigger has semicolons of its own, so a
// statement ends at the END that starts a line, which is how the migrations write it.
func createTriggers(text string) []string {
	var out []string
	for {
		i := strings.Index(text, "CREATE TRIGGER ")
		if i < 0 {
			return out
		}
		text = text[i:]
		j := strings.Index(text, "\nEND;")
		if j < 0 {
			return out
		}
		out = append(out, text[:j+len("\nEND")])
		text = text[j:]
	}
}

// normalizeSQL collapses white space and drops IF NOT EXISTS, which SQLite leaves out of the stored text.
func normalizeSQL(stmt string) string {
	stmt = strings.Join(strings.Fields(stmt), " ")
	return strings.Replace(stmt, "CREATE TRIGGER IF NOT EXISTS ", "CREATE TRIGGER ", 1)
}
