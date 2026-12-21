// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Setting is a setting saved in the admin web UI or the admin API, for a key that the config file does not set
// (decision 0007). The store keeps the value as text; the config package reads it.
//
// TODO(#24): a secret value, such as the client secret of OIDC, is sealed per field with AES-GCM before it is
// stored (decision 0032). Until then a setting holds no secret.
type Setting struct {
	// Key is the path of the key in the config reference, such as mirrors.npm-main.policy.cooldown.
	Key   string
	Value string
	// Reason and Owner are required for a setting that opens a strict default (decision 0029); the store keeps them
	// for every setting and leaves that rule to the caller.
	Reason string
	Owner  string
	// ChangedBy is the user or token that saved the value, or local:<user> for a command on the host, named by the
	// operating system user of the local socket (decision 0034). ChangedAt is the time from the command.
	ChangedBy string
	ChangedAt time.Time
}

func (s Setting) check() error {
	switch {
	case s.Key == "":
		return errors.New("a setting needs a key")
	case s.ChangedBy == "":
		return fmt.Errorf("setting %s: the user or token that changed it is missing", s.Key)
	case s.ChangedAt.IsZero():
		return fmt.Errorf("setting %s: the time of the change is missing", s.Key)
	}
	return checkTime("setting "+s.Key+": the time of the change", s.ChangedAt)
}

// SetSetting stores s, in place of a value that is stored for its key.
func (a *Agreed) SetSetting(ctx context.Context, s Setting) error {
	if err := s.check(); err != nil {
		return err
	}
	_, err := a.tx.ExecContext(ctx, `INSERT INTO settings (key, value, reason, owner, changed_by, changed_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, reason = excluded.reason, owner = excluded.owner,
			changed_by = excluded.changed_by, changed_at = excluded.changed_at`,
		s.Key, s.Value, s.Reason, s.Owner, s.ChangedBy, micros(s.ChangedAt))
	if err != nil {
		return fmt.Errorf("store setting %s: %w", s.Key, err)
	}
	return nil
}

// DeleteSetting removes the stored value of key, such as when the config file starts to set the key. It returns an
// error that wraps ErrNotFound when no value is stored.
func (a *Agreed) DeleteSetting(ctx context.Context, key string) error {
	res, err := a.tx.ExecContext(ctx, "DELETE FROM settings WHERE key = ?", key)
	if err != nil {
		return fmt.Errorf("delete setting %s: %w", key, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete setting %s: %w", key, err)
	}
	if n == 0 {
		return fmt.Errorf("delete setting %s: %w", key, ErrNotFound)
	}
	return nil
}

// Setting returns the stored setting of key, or an error that wraps ErrNotFound.
func (s *Store) Setting(ctx context.Context, key string) (Setting, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT key, value, reason, owner, changed_by, changed_at FROM settings WHERE key = ?", key)
	st, err := scanSetting(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Setting{}, fmt.Errorf("setting %s: %w", key, ErrNotFound)
	}
	if err != nil {
		return Setting{}, fmt.Errorf("read setting %s: %w", key, err)
	}
	return st, nil
}

// Settings returns every stored setting, ordered by key.
func (s *Store) Settings(ctx context.Context) ([]Setting, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT key, value, reason, owner, changed_by, changed_at FROM settings ORDER BY key")
	if err != nil {
		return nil, fmt.Errorf("read the settings: %w", err)
	}
	defer rows.Close()
	var out []Setting
	for rows.Next() {
		st, err := scanSetting(rows)
		if err != nil {
			return nil, fmt.Errorf("read the settings: %w", err)
		}
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the settings: %w", err)
	}
	return out, nil
}

// SettingsUnder returns the stored settings whose key starts with prefix, such as "mirrors.npm-main.", ordered by
// key.
func (s *Store) SettingsUnder(ctx context.Context, prefix string) ([]Setting, error) {
	return readSettingsUnder(ctx, s.db, prefix)
}

// SettingsUnder returns the stored settings whose key starts with prefix in the transaction of a, ordered by key.
func (a *Agreed) SettingsUnder(ctx context.Context, prefix string) ([]Setting, error) {
	return readSettingsUnder(ctx, a.tx, prefix)
}

// DeleteSettingsUnder removes every stored setting whose key starts with prefix and returns how many it removed. An
// empty prefix is refused: it would remove every setting.
func (a *Agreed) DeleteSettingsUnder(ctx context.Context, prefix string) (int64, error) {
	if prefix == "" {
		return 0, errors.New("delete settings: the prefix is empty")
	}
	// substr compares the bytes exactly; LIKE would read _ and % in the prefix as patterns.
	res, err := a.tx.ExecContext(ctx, "DELETE FROM settings WHERE substr(key, 1, length(?)) = ?", prefix, prefix)
	if err != nil {
		return 0, fmt.Errorf("delete the settings under %s: %w", prefix, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete the settings under %s: %w", prefix, err)
	}
	return n, nil
}

func readSettingsUnder(ctx context.Context, q queryer, prefix string) ([]Setting, error) {
	if prefix == "" {
		return nil, errors.New("read settings: the prefix is empty")
	}
	rows, err := q.QueryContext(ctx, "SELECT key, value, reason, owner, changed_by, changed_at FROM settings "+
		"WHERE substr(key, 1, length(?)) = ? ORDER BY key", prefix, prefix)
	if err != nil {
		return nil, fmt.Errorf("read the settings under %s: %w", prefix, err)
	}
	defer rows.Close()
	var out []Setting
	for rows.Next() {
		st, err := scanSetting(rows)
		if err != nil {
			return nil, fmt.Errorf("read the settings under %s: %w", prefix, err)
		}
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the settings under %s: %w", prefix, err)
	}
	return out, nil
}

func scanSetting(row interface{ Scan(...any) error }) (Setting, error) {
	var st Setting
	var at int64
	if err := row.Scan(&st.Key, &st.Value, &st.Reason, &st.Owner, &st.ChangedBy, &at); err != nil {
		return Setting{}, err
	}
	st.ChangedAt = fromMicros(at)
	return st, nil
}
