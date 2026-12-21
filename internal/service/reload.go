// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// newCoreState builds every mirror of s with its upstream client from doers.
func newCoreState(s *config.Settings, doers map[string]Doer) (*coreState, error) {
	mirrors, err := buildMirrors(s, doers)
	if err != nil {
		return nil, err
	}
	return &coreState{mirrors: mirrors, feedMaxAge: s.Feed.MaxAge}, nil
}

// PrepareReload builds the mirrors of s with the upstream clients doers, with the checks of New, and returns the
// function that puts them in force. It changes nothing: a mirror that does not build refuses the whole reload. A
// request that is being answered finishes with the mirror it started with (docs/concepts/07-configuration.md,
// Reload).
func (c *Core) PrepareReload(s *config.Settings, doers map[string]Doer) (commit func(), err error) {
	st, err := newCoreState(s, doers)
	if err != nil {
		return nil, err
	}
	return func() { c.state.Store(st) }, nil
}

// PrepareReload checks the API settings of s and returns the function that puts them in force: api.rate_limit
// counts from the next request, and a bucket that holds more than the new burst is cut to it.
func (a *API) PrepareReload(s *config.Settings) (commit func(), err error) {
	rate := s.API.RateLimit
	if err := checkRate(rate); err != nil {
		return nil, err
	}
	return func() { a.rate.setRate(float64(rate), burstFactor*rate) }, nil
}

// checkRate applies the range of api.rate_limit in the config reference.
func checkRate(rate int) error {
	if rate < 1 || rate > 1000 {
		return errors.New("service: api.rate_limit must be from 1 to 1000")
	}
	return nil
}

// Reload is the record of one reload of the config file for the audit log.
type Reload struct {
	Time time.Time
	// Actor is the operator of the host who called the reload, and Notes the facts that go first on the entry: the
	// uid or sid and the pid of the caller.
	Actor audit.Actor
	Notes []audit.Note
	// File is the config file that was read.
	File    string
	Changes []config.Change
}

// RecordReload writes the config.reload entry of r, with the keys that changed and their old and new values
// (docs/concepts/07-configuration.md, Reload). A value is never a secret: the settings hold only references. When
// the changes do not fit the details of one entry, they go into as many entries as needed, numbered with the note
// part, all in one transaction. An error means nothing was written, and the reload must change nothing.
func RecordReload(ctx context.Context, st *store.Store, log *audit.Log, r Reload) error {
	changes := make([]audit.Change, len(r.Changes))
	for i, c := range r.Changes {
		changes[i] = audit.Change{Key: c.Key, Old: c.Old, New: c.New}
	}
	notes := append(append([]audit.Note(nil), r.Notes...), audit.Note{Name: "file", Value: r.File},
		audit.Note{Name: "keys", Value: strconv.Itoa(len(changes))})
	parts, err := splitChanges(changes, notes)
	if err != nil {
		return err
	}
	return st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		for i, part := range parts {
			n := notes
			if len(parts) > 1 {
				n = append(append([]audit.Note(nil), notes...),
					audit.Note{Name: "part", Value: fmt.Sprintf("%d/%d", i+1, len(parts))})
			}
			e := audit.Event{Time: r.Time, Kind: audit.ConfigReload, Actor: r.Actor, Port: audit.LocalSocket,
				Changes: part, Notes: n}
			if _, err := log.Append(ctx, w, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// reserve is the room in the details of an entry for the note part and the JSON around the changes.
const reserve = 256

// splitChanges puts the changes into parts whose details each fit audit.MaxDetails together with notes. A reload
// without changes is one entry without changes.
func splitChanges(changes []audit.Change, notes []audit.Note) ([][]audit.Change, error) {
	b, err := json.Marshal(notes)
	if err != nil {
		return nil, err
	}
	room := audit.MaxDetails - len(b) - reserve
	parts := [][]audit.Change{nil}
	used := 0
	for _, c := range changes {
		b, err := json.Marshal(c)
		if err != nil {
			return nil, err
		}
		size := len(b) + 1
		if size > room {
			return nil, fmt.Errorf("the change of %s does not fit an audit log entry", c.Key)
		}
		if used+size > room {
			parts = append(parts, nil)
			used = 0
		}
		parts[len(parts)-1] = append(parts[len(parts)-1], c)
		used += size
	}
	return parts, nil
}
