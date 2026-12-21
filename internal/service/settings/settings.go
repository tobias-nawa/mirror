// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package settings holds the operations of the admin API on the settings and on the private namespaces
// (docs/concepts/07-configuration.md, "Which value wins"; docs/concepts/08-api.md, "Changes";
// docs/concepts/04-policy-model.md). A setting of the database adds to the config file and never overrides it: a
// key that the file sets is read only, and with database.ignore_settings the database adds nothing. A change takes
// effect without a restart through the reload path of the node (service.Applier), which checks the whole new
// settings by every rule of the config reference before anything changes.
package settings

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

// The scopes of docs/concepts/05-roles-and-auth.md and docs/concepts/08-api.md, "Changes".
const (
	scopeRead    = "settings.read"
	scopePolicy  = "policy.write"
	scopeCache   = "cache.write"
	scopeMirrors = "mirrors.write"
)

// The sources of a setting.
const (
	SourceDefault  = "default"
	SourceFile     = "file"
	SourceDatabase = "database"
)

// ListParams are the query parameters of listSettings.
var ListParams = []string{"prefix", "source"}

// pathValue stands for the value of a path on the host: a path is set only in the config file, and the answer of
// the API does not show the folders of the host; `mirror config show` on the host prints it.
const pathValue = "(a path on the host; mirror config show prints it)"

// Setting is one key as listSettings shows it (Setting of api/openapi.yaml).
type Setting struct {
	// Value is a string, a bool, an int64, a list of strings, or nil for a key that is not set.
	Value    any    `json:"value"`
	Source   string `json:"source"`
	Kind     string `json:"kind"`
	Class    string `json:"class"`
	Writable bool   `json:"writable"`
}

// View is the answer of listSettings and updateSettings: one member per key path, and the ETag of every setting,
// which updateSettings takes in If-Match.
type View struct {
	Settings map[string]Setting
	ETag     string
}

// Ops are the operations on the settings and the private namespaces.
type Ops struct {
	api *service.API
}

// New returns the operations on the API part of the core.
func New(api *service.API) *Ops { return &Ops{api: api} }

// scopeOf returns the scope that owns the table of the key k, or "" for a key that no token can change: a key of
// [oidc] and [auth] needs auth.write, which no token holds, and no scope owns [api].
func scopeOf(k config.Key) string {
	switch k.Table() {
	case "policy", "feed", "update":
		return scopePolicy
	case "cache":
		return scopeCache
	case "mirror":
		return scopeMirrors
	}
	return ""
}

// viewOf returns every setting of s with its value, source, kind, class, and whether updateSettings can change it.
// A list that is merged by entry, such as the deny entries, is left out: it has a route of its own.
func viewOf(s *config.Settings) View {
	out := map[string]Setting{}
	for _, l := range s.Lines() {
		k, err := config.ParseKey(l.Key)
		if err != nil || k.Type == config.TypeEntries {
			continue
		}
		v := Setting{Source: l.Source, Kind: k.Kind, Class: k.Class}
		switch {
		case k.Type == config.TypePath:
			v.Value = pathValue
		default:
			// Lines writes every value as the config file does, so ValueOf reads it.
			v.Value, _ = config.ValueOf(l.Value)
		}
		v.Writable = config.Storable(k) && scopeOf(k) != "" && l.Source != SourceFile &&
			!s.Database.IgnoreSettings
		out[l.Key] = v
	}
	return View{Settings: out, ETag: etagOf(out)}
}

// etagOf is the first 32 hex digits of the sha256 of the answer without its etag (docs/concepts/08-api.md,
// "Changes"): {"settings":{...}}, the members sorted by path as encoding/json writes a map.
func etagOf(settings map[string]Setting) string {
	// A map of strings, bools, numbers, and lists of strings always marshals.
	b, _ := json.Marshal(struct {
		Settings map[string]Setting `json:"settings"`
	}{settings})
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// List returns every setting in force (listSettings), filtered by the prefix of the path and by the source. The
// ETag is that of every setting, also of a filtered answer, so it names the settings that a change is made on.
func (o *Ops) List(who service.APICaller, q service.Query) (View, error) {
	if err := o.api.Require(who, scopeRead); err != nil {
		return View{}, err
	}
	prefix, err := q.Text("prefix", 300, nil)
	if err != nil {
		return View{}, err
	}
	source, err := q.Enum("source", "", SourceDefault, SourceFile, SourceDatabase)
	if err != nil {
		return View{}, err
	}
	all := viewOf(o.api.Settings())
	out := View{Settings: map[string]Setting{}, ETag: all.ETag}
	for path, v := range all.Settings {
		if strings.HasPrefix(path, prefix) && service.Keep(source, v.Source) {
			out.Settings[path] = v
		}
	}
	return out, nil
}
