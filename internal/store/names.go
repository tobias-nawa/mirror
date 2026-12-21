// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// The reads of names for the ids that one page of the API shows: they read the name columns only, so no password
// hash is unsealed and no list of scopes is read.

// MaxNameIDs bounds the ids of one read of names: a page of the API has at most 500 entries, each with at most one
// user and one token, and SQLite takes at most 32766 parameters in a statement
// (https://www.sqlite.org/limits.html#max_variable_number).
const MaxNameIDs = 1000

// TokenName is the name of a token and the id of its owner; OwnerID is 0 for a machine token.
type TokenName struct {
	Name    string
	OwnerID int64
}

// UserNames returns the names of the users with ids. An id without a user is not in the map.
func (s *Store) UserNames(ctx context.Context, ids []int64) (map[int64]string, error) {
	out := map[int64]string{}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	err := s.readNames(ctx, "SELECT id, name FROM users WHERE id IN ", args, func(rows *sql.Rows) error {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		out[id] = name
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the names of users: %w", err)
	}
	return out, nil
}

// TokenNames returns the names and owners of the tokens with ids. An id without a token is not in the map.
func (s *Store) TokenNames(ctx context.Context, ids []string) (map[string]TokenName, error) {
	out := map[string]TokenName{}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	err := s.readNames(ctx, "SELECT id, name, owner_id FROM tokens WHERE id IN ", args, func(rows *sql.Rows) error {
		var id string
		var t TokenName
		var owner sql.NullInt64
		if err := rows.Scan(&id, &t.Name, &owner); err != nil {
			return err
		}
		t.OwnerID = owner.Int64
		out[id] = t
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the names of tokens: %w", err)
	}
	return out, nil
}

// readNames runs query with an IN list of args and calls scan for each row. Without args it reads nothing.
func (s *Store) readNames(ctx context.Context, query string, args []any, scan func(*sql.Rows) error) error {
	if len(args) == 0 {
		return nil
	}
	if len(args) > MaxNameIDs {
		return fmt.Errorf("%d ids; at most %d", len(args), MaxNameIDs)
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")
	rows, err := s.db.QueryContext(ctx, query+"("+marks+")", args...)
	if err != nil {
		return err
	}
	for rows.Next() {
		if err := scan(rows); err != nil {
			return errors.Join(err, rows.Close())
		}
	}
	return errors.Join(rows.Err(), rows.Close())
}
