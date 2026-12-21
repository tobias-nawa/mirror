// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Setting is a setting saved in the admin web UI or the admin API, for a key that the config file does not set
// (decision 0007). The store keeps the value as text; the config package reads it.
//
// TODO(#309): a secret value, such as the client secret of OIDC, is sealed per field with AES-GCM before it is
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
	// MirrorType is the package type of the mirror that a setting of one mirror, a key under mirrors.<name>., was
	// saved for; empty for any other key. A row from an earlier schema version may have none.
	MirrorType string
}

func (s Setting) check() error {
	switch {
	case s.Key == "":
		return errors.New("a setting needs a key")
	case strings.HasPrefix(s.Key, "mirrors.") != (s.MirrorType != ""):
		return fmt.Errorf("setting %s: a setting of a mirror names the package type of the mirror, and no other "+
			"setting does", s.Key)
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
	_, err := a.tx.ExecContext(ctx, `INSERT INTO settings (key, value, reason, owner, changed_by, changed_at,
			mirror_type)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, reason = excluded.reason, owner = excluded.owner,
			changed_by = excluded.changed_by, changed_at = excluded.changed_at, mirror_type = excluded.mirror_type`,
		s.Key, s.Value, s.Reason, s.Owner, s.ChangedBy, micros(s.ChangedAt), nullString(s.MirrorType))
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
		"SELECT key, value, reason, owner, changed_by, changed_at, mirror_type FROM settings WHERE key = ?", key)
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
func (s *Store) Settings(ctx context.Context) ([]Setting, error) { return readSettings(ctx, s.db) }

func readSettings(ctx context.Context, q queryer) ([]Setting, error) {
	rows, err := q.QueryContext(ctx,
		"SELECT key, value, reason, owner, changed_by, changed_at, mirror_type FROM settings ORDER BY key")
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
	rows, err := q.QueryContext(ctx, "SELECT key, value, reason, owner, changed_by, changed_at, mirror_type "+
		"FROM settings WHERE substr(key, 1, length(?)) = ? ORDER BY key", prefix, prefix)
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
	var typ sql.NullString
	if err := row.Scan(&st.Key, &st.Value, &st.Reason, &st.Owner, &st.ChangedBy, &at, &typ); err != nil {
		return Setting{}, err
	}
	st.ChangedAt, st.MirrorType = fromMicros(at), typ.String
	return st, nil
}

// MirrorRemoval is what RemoveMirror removed with a mirror: the ids of each kind of row, the number of blob uses and
// of token limits, and the pull tokens it revoked.
type MirrorRemoval struct {
	DenyEntries, AllowEntries, Exemptions, ClosedRequests, MalwareReleases, Pins []int64
	BlobUses, TokenLimits                                                        int64
	// RevokedTokens are the pull tokens that were limited to the mirror alone, in order.
	RevokedTokens []string
}

// RemoveMirror removes, in the transaction of a, what belongs to the mirror name and to no other (docs/concepts/
// 09-storage-and-cache.md, "A removed mirror"): its deny and allow entries, exemptions, malware releases, pins, blob
// uses, and the rows that limit pull tokens to it. An open request for an exemption on it is closed, decided by by
// at at; a request is never deleted. A pull token limited to this mirror alone is revoked at at, so that no token
// loses its last limit and works on every mirror. The settings of the mirror, its hash records, and the audit log
// stay; the caller removes the settings.
func (a *Agreed) RemoveMirror(ctx context.Context, name, by string, at time.Time) (MirrorRemoval, error) {
	if err := checkTime("the removal of mirror "+name, at); err != nil {
		return MirrorRemoval{}, err
	}
	var r MirrorRemoval
	for _, step := range []struct {
		ids   *[]int64
		query string
		args  []any
	}{
		{&r.DenyEntries, "DELETE FROM deny_entries WHERE level = 'mirror' AND scope = ? RETURNING id", []any{name}},
		{&r.AllowEntries, "DELETE FROM allow_entries WHERE level = 'mirror' AND scope = ? RETURNING id", []any{name}},
		{&r.Exemptions, "DELETE FROM exemptions WHERE mirror = ? RETURNING id", []any{name}},
		{&r.ClosedRequests, "UPDATE exemption_requests SET state = 'closed', decided_by = ?, decided_at = " +
			"MAX(?, created_at) WHERE mirror = ? AND state = 'open' RETURNING id", []any{by, micros(at), name}},
		{&r.MalwareReleases, "DELETE FROM malware_releases WHERE mirror = ? RETURNING id", []any{name}},
		{&r.Pins, "DELETE FROM pins WHERE mirror = ? RETURNING id", []any{name}},
	} {
		ids, err := returnedIDs[int64](ctx, a.tx, step.query, step.args...)
		if err != nil {
			return MirrorRemoval{}, fmt.Errorf("remove mirror %s: %w", name, err)
		}
		*step.ids = ids
	}
	revoked, err := returnedIDs[string](ctx, a.tx, `UPDATE tokens SET revoked_at = MAX(?, created_at)
		WHERE revoked_at IS NULL AND id IN (SELECT token_id FROM token_mirrors WHERE mirror = ?)
		AND NOT EXISTS (SELECT 1 FROM token_mirrors m WHERE m.token_id = tokens.id AND m.mirror <> ?) RETURNING id`,
		micros(at), name, name)
	if err != nil {
		return MirrorRemoval{}, fmt.Errorf("remove mirror %s: revoke its pull tokens: %w", name, err)
	}
	r.RevokedTokens = revoked
	if r.BlobUses, err = a.deleted(ctx, "DELETE FROM blob_uses WHERE mirror = ?", name); err != nil {
		return MirrorRemoval{}, fmt.Errorf("remove mirror %s: %w", name, err)
	}
	if r.TokenLimits, err = a.deleted(ctx, "DELETE FROM token_mirrors WHERE mirror = ?", name); err != nil {
		return MirrorRemoval{}, fmt.Errorf("remove mirror %s: %w", name, err)
	}
	if len(r.DenyEntries)+len(r.AllowEntries)+len(r.Exemptions) > 0 {
		// The triggers counted each removal; the next decision reads the policy again.
		if err := a.countEntryChange(ctx); err != nil {
			return MirrorRemoval{}, fmt.Errorf("remove mirror %s: %w", name, err)
		}
	}
	return r, nil
}

// deleted runs the statement query and returns the number of rows it changed.
func (a *Agreed) deleted(ctx context.Context, query string, args ...any) (int64, error) {
	res, err := a.tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// returnedIDs runs query, whose RETURNING clause names one column, and returns the values in order: RETURNING gives
// the rows in no fixed order (https://www.sqlite.org/lang_returning.html).
func returnedIDs[T int64 | string](ctx context.Context, tx *sql.Tx, query string, args ...any) ([]T, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var v T
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Sort(out)
	return out, nil
}
