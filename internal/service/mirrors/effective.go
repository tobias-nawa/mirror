// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The mirrors of the database join the mirrors of the config file in one config.Settings, which the core and the API
// read: a mirror added through the API is served like one of the file (docs/concepts/07-configuration.md, "Which
// value wins"). A mirror of the file always wins: the database is not read for a name the file defines.

// Effective returns file with the mirrors of the database added, for the start and each reload: file is the
// settings of the config file alone. With database.ignore_settings the file is the whole truth and the database is
// not read. A mirror of the database that no longer passes the checks of the file, such as after the file made the
// cooldown of its package type longer, is left out: it is not served until an admin fixes it. Left names it; each
// name in it matches MirrorName of api/openapi.yaml.
//
// TODO(#30): a name that the file starts to define leaves the database with an audit log entry, at the start or
// the reload (docs/concepts/07-configuration.md); until then the file wins and the rows of the database stay.
func Effective(ctx context.Context, st *store.Store, file *config.Settings) (next *config.Settings, left []string,
	err error) {
	if file.Database.IgnoreSettings {
		return file, nil, nil
	}
	rows, err := st.SettingsUnder(ctx, "mirrors.")
	if err != nil {
		return nil, nil, fmt.Errorf("read the mirrors of the database: %w", err)
	}
	next = withMirrors(file)
	byName := groupRows(rows)
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		if m := file.Mirrors[name]; m != nil && !m.Database {
			continue
		}
		k, err := fromRows(name, byName[name])
		if err == nil {
			err = keysOK(k)
		}
		var m *config.Mirror
		if err == nil {
			m, err = checked(next, name, k)
		}
		if err != nil {
			left = append(left, name)
			continue
		}
		next.Mirrors[name] = m
	}
	return next, left, nil
}

// groupRows groups the settings under "mirrors." by the name of their mirror. A key without a name after the prefix
// belongs to no mirror and is left out.
func groupRows(rows []store.Setting) map[string][]store.Setting {
	out := map[string][]store.Setting{}
	for _, r := range rows {
		rest := strings.TrimPrefix(r.Key, "mirrors.")
		name, _, ok := strings.Cut(rest, ".")
		if !ok || !validName(name) {
			continue
		}
		out[name] = append(out[name], r)
	}
	return out
}

// keysOK checks that k holds the two keys every mirror needs; the loader checks the rest.
func keysOK(k Keys) error {
	if k.text("type") == "" || k.text("upstream") == "" {
		return errors.New("a mirror of the database has no type or no upstream")
	}
	return nil
}

// withMirrors returns a copy of s whose map of mirrors can change without changing s. The settings in force are
// never changed: a change builds new ones.
func withMirrors(s *config.Settings) *config.Settings {
	next := *s
	next.Mirrors = maps.Clone(s.Mirrors)
	if next.Mirrors == nil {
		next.Mirrors = map[string]*config.Mirror{}
	}
	return &next
}

// validName reports whether s is a mirror name: 1 to 63 of a to z, 0 to 9, and -, not at the start or end
// (MirrorName of api/openapi.yaml).
func validName(s string) bool { return mirrorName.MatchString(s) }
