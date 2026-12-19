// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
	{"publish_times_never_replaced", "publish_times"},
	{"publish_times_never_changed", "publish_times"},
	{"publish_times_never_deleted", "publish_times"},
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
	{"token_mirrors_never_deleted", "token_mirrors"},
	{"tokens_rotation_final", "tokens"},
	{"tokens_not_rotated_at_creation", "tokens"},
	{"users_must_change_local", "users"},
	{"users_must_change_local_insert", "users"},
}

// checkGuards refuses a database in which a trigger of guardTriggers is missing or sits on another table. It names
// every missing trigger, so the operator can compare with a backup.
func (s *Store) checkGuards(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, "SELECT name, tbl_name FROM sqlite_schema WHERE type = 'trigger'")
	if err != nil {
		return fmt.Errorf("database file %s: read the triggers: %w", s.name, err)
	}
	defer rows.Close()
	var found [][2]string
	for rows.Next() {
		var t [2]string
		if err := rows.Scan(&t[0], &t[1]); err != nil {
			return fmt.Errorf("database file %s: read the triggers: %w", s.name, err)
		}
		found = append(found, t)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("database file %s: read the triggers: %w", s.name, err)
	}
	var missing []string
	for _, t := range guardTriggers {
		if !slices.Contains(found, t) {
			missing = append(missing, t[0])
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("database file %s: the triggers %s are missing: %w; restore a backup",
			s.name, strings.Join(missing, ", "), ErrSchemaDamaged)
	}
	return nil
}
