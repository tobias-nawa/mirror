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
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The mirrors of the database join the mirrors of the config file in one config.Settings, which the core and the API
// read: a mirror added through the API is served like one of the file (docs/concepts/07-configuration.md, "Which
// value wins").

// Result is the settings of the file with the mirrors of the database (see Effective).
type Result struct {
	Settings *config.Settings
	// Left are the mirrors of the database that no longer pass the checks of the file, such as after the file made
	// the cooldown of their package type longer, or that serve a private namespace that the file gave another
	// mirror: they are not served until an admin fixes them. Taken names the mirrors of the database whose name the
	// file now defines. Each name matches MirrorName of api/openapi.yaml.
	Left  []Left
	Taken []string
}

// Left is a mirror of the database that is not served, and why. The reason repeats no value of the database.
type Left struct {
	Name, Reason string
}

// Effective returns file with the mirrors of the database added, for the start and each reload: file is the
// settings of the config file alone. With database.ignore_settings the file is the whole truth and the database is
// not read. A mirror of the file always wins: the rows of a name in Taken are not read, and Drop removes them once
// the settings are in force (docs/concepts/07-configuration.md, "A key that the file starts to set leaves the
// database").
func Effective(ctx context.Context, st *store.Store, file *config.Settings) (Result, error) {
	if file.Database.IgnoreSettings {
		return Result{Settings: file}, nil
	}
	rows, err := st.SettingsUnder(ctx, "mirrors.")
	if err != nil {
		return Result{}, fmt.Errorf("read the mirrors of the database: %w", err)
	}
	return effective(file, rows), nil
}

// Join adds the mirrors of the database in rows (config.Stored.MirrorRows) to loaded, the settings that a change of
// the settings builds with config.LoadStored, so the change keeps them in force and checks a change of their
// policy with the rules of the config file. A mirror of the database that is in force in old and does not pass the
// checks of loaded refuses the change with its reason: the change would stop serving it.
func Join(old, loaded *config.Settings, rows map[string]string) (*config.Settings, error) {
	if loaded.Database.IgnoreSettings {
		return loaded, nil
	}
	list := make([]store.Setting, 0, len(rows))
	for _, key := range slices.Sorted(maps.Keys(rows)) {
		list = append(list, store.Setting{Key: key, Value: rows[key]})
	}
	res := effective(loaded, list)
	for _, l := range res.Left {
		if m := old.Mirrors[l.Name]; m != nil && m.Database {
			return nil, service.InvalidBody("the mirror " + l.Name + " would no longer pass the checks: " + l.Reason)
		}
	}
	return res.Settings, nil
}

// effective returns file with the mirrors of the database in rows added.
func effective(file *config.Settings, rows []store.Setting) Result {
	out := Result{Settings: withMirrors(file)}
	byName := groupRows(rows)
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		if m := file.Mirrors[name]; m != nil && !m.Database {
			out.Taken = append(out.Taken, name)
			continue
		}
		m, err := loadRows(out.Settings, name, byName[name])
		if err != nil {
			out.Left = append(out.Left, Left{Name: name, Reason: reasonOf(err)})
			continue
		}
		out.Settings.Mirrors[name] = m
	}
	return out
}

// Drop removes the rows of the mirrors names of the database, whose names the config file now defines, each with an
// audit log entry mirror.remove of the system that holds the old values. log writes the entries at the time now.
func Drop(ctx context.Context, st *store.Store, log *audit.Log, now time.Time, names []string) error {
	for _, name := range names {
		err := st.WriteAgreed(ctx, func(a *store.Agreed) error {
			rows, err := a.SettingsUnder(ctx, prefix(name))
			if err != nil {
				return err
			}
			old, err := fromRows(name, rows)
			if err != nil || len(old) == 0 {
				return err
			}
			if _, err := a.DeleteSettingsUnder(ctx, prefix(name)); err != nil {
				return err
			}
			return log.AppendParts(ctx, a.AuditLog(), audit.Event{Time: now, Kind: audit.MirrorRemove,
				Actor: audit.System, Mirror: name, Changes: changes(name, old, nil),
				Notes: []audit.Note{{Name: "cause", Value: "the config file defines the mirror"}}})
		})
		if err != nil {
			return fmt.Errorf("remove the mirror %s of the database: %w", name, err)
		}
	}
	return nil
}

// loadRows loads the mirror name from its rows below the settings cur, which hold the mirrors already in force.
func loadRows(cur *config.Settings, name string, rows []store.Setting) (*config.Mirror, error) {
	k, err := fromRows(name, rows)
	if err == nil {
		err = keysOK(k)
	}
	if err != nil {
		return nil, err
	}
	return checked(cur, name, k)
}

// reasonOf is the reason of a mirror that is left out: the detail of a problem, which names keys and never their
// values, or the text of an error of the rows.
func reasonOf(err error) string {
	var p *service.Problem
	if errors.As(err, &p) {
		return p.Detail
	}
	return err.Error()
}

// groupRows groups the settings under "mirrors." by the name of their mirror. A key without a name after the prefix
// belongs to no mirror and is left out, and so are the rows of a name without a row of its type: they are settings
// of a mirror of the file, which updateSettings stores (service.StoredState).
func groupRows(rows []store.Setting) map[string][]store.Setting {
	out := map[string][]store.Setting{}
	typed := map[string]bool{}
	for _, r := range rows {
		rest := strings.TrimPrefix(r.Key, "mirrors.")
		name, key, ok := strings.Cut(rest, ".")
		if !ok || !validName(name) {
			continue
		}
		typed[name] = typed[name] || key == "type"
		out[name] = append(out[name], r)
	}
	for name := range out {
		if !typed[name] {
			delete(out, name)
		}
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
