// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package entries

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The sources of an entry.
const (
	SourceFile     = "file"
	SourceDatabase = "database"
)

// View is a deny or an allow entry as the admin API shows it (DenyEntry of api/openapi.yaml). Exactly one of Type
// and Mirror is set. An entry of the config file has no CreatedBy and no CreatedAt. Package is the name in the form
// the policy compares, for an entry of the file as well, so both lists match a filter by the same name.
type View struct {
	ID, Type, Mirror         string
	Package, Version, Reason string
	Source, CreatedBy        string
	CreatedAt                time.Time
	// InForce is false for an entry of the database that decides nothing now: with database.ignore_settings, on
	// a mirror that the config does not hold, or on a mirror that has another package type.
	InForce bool
	// ETag is the strong entity tag of the entry, quoted, for If-Match.
	ETag string
}

// canon is the answer of the GET of one entry without its etag, member by member as the admin API writes it, so the
// ETag is the first 32 hex digits of the sha256 of that answer (docs/concepts/08-api.md, "Changes").
type canon struct {
	ID        string `json:"id"`
	Type      string `json:"type,omitempty"`
	Mirror    string `json:"mirror,omitempty"`
	Package   string `json:"package"`
	Version   string `json:"version,omitempty"`
	Reason    string `json:"reason"`
	Source    string `json:"source"`
	InForce   bool   `json:"in_force"`
	CreatedBy string `json:"created_by,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
}

// seal sets the ETag of v from its other fields.
func (v *View) seal() {
	c := canon{ID: v.ID, Type: v.Type, Mirror: v.Mirror, Package: v.Package, Version: v.Version, Reason: v.Reason,
		Source: v.Source, InForce: v.InForce, CreatedBy: v.CreatedBy}
	if !v.CreatedAt.IsZero() {
		c.CreatedAt = v.CreatedAt.UTC().Format(time.RFC3339)
	}
	// A struct of strings and a bool always marshals.
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	v.ETag = `"` + hex.EncodeToString(sum[:16]) + `"`
}

// place sets Type or Mirror by the level of an entry.
func (v *View) place(level, scope string) {
	if level == store.LevelMirror {
		v.Mirror = scope
		return
	}
	v.Type = scope
}

// DBView is the entry e of the database as the API shows it, with whether it decides under the settings s. An entry
// of a mirror that s does not hold is inactive, and in force again when a mirror of the same name and type comes
// back.
func DBView(e store.PolicyEntry, s *config.Settings) View {
	v := View{ID: strconv.FormatInt(e.ID, 10), Package: e.Package, Version: e.Version, Reason: e.Reason,
		Source: SourceDatabase, CreatedBy: e.CreatedBy, CreatedAt: e.CreatedAt}
	if !s.Database.IgnoreSettings {
		mc := s.Mirrors[e.Scope]
		v.InForce = e.Level == store.LevelType || mc != nil && mc.Type == e.Type
	}
	v.place(e.Level, e.Scope)
	v.seal()
	return v
}

// FileEntry is an entry of the config file with its key (see Key); the key is empty when the rules of the package
// type refuse the entry, which then stopped the start already.
type FileEntry struct {
	View View
	Key  string
}

// FromFile returns the entries of list in the config file. The id of each is "f" and the first 32 hex digits of the
// sha256 of its list, level, scope, package, and version as the file writes them, so it is the same on every read
// and every node.
func FromFile(s *config.Settings, list store.EntryList) []FileEntry {
	var out []FileEntry
	add := func(level, scope, typ string, p config.Policy) {
		rules := p.Deny
		if list == store.AllowEntries {
			rules = p.Allow
		}
		for _, r := range rules {
			sum := sha256.Sum256([]byte(strings.Join([]string{listName(list), level, scope, r.Package, r.Version},
				"\x00")))
			v := View{ID: "f" + hex.EncodeToString(sum[:16]), Package: r.Package, Version: r.Version,
				Reason: r.Reason, Source: SourceFile, InForce: true}
			var key string
			if rules, ok := RulesOf(typ); ok {
				k, n, err := Key(rules, list, level, scope, policy.Entry{Package: r.Package, Version: r.Version,
					Reason: r.Reason})
				if err == nil {
					key, v.Package = k, n.Package
				}
			}
			v.place(level, scope)
			v.seal()
			out = append(out, FileEntry{View: v, Key: key})
		}
	}
	for name, ts := range s.Types {
		if ts != nil {
			add(store.LevelType, name, name, ts.Policy)
		}
	}
	for name, mc := range s.Mirrors {
		if mc != nil {
			add(store.LevelMirror, name, mc.Type, mc.Policy)
		}
	}
	return out
}
