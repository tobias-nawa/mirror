// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package settings

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/safetext"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// change is a checked member of a patch: its key and its value as the config file writes it, or "" to remove the
// value from the database. For a row of a mirror of the database, text is the value as JSON, as its rows hold it.
type change struct {
	key  config.Key
	text string
	row  bool
}

var errIgnored = service.NewProblem(service.ProblemSettingsIgnored, "database.ignore_settings is true, so the "+
	"settings of the database are not used and cannot change; change the config file and reload it")

// Update changes settings of the database with a merge patch (updateSettings). values are the If-Match headers:
// the change happens only when the settings in force still have that ETag. Every key needs the scope that owns its
// table. The whole new settings are checked by the rules of the config reference and put in force as a reload
// does; the answer holds every setting after the change.
func (o *Ops) Update(ctx context.Context, who service.APICaller, values []string, body func() ([]byte, error)) (
	View, error) {
	if err := o.api.Require(who, scopePolicy, scopeMirrors, scopeCache); err != nil {
		return View{}, err
	}
	raw, err := body()
	if err != nil {
		return View{}, err
	}
	members, err := DecodePatch(raw)
	if err != nil {
		return View{}, err
	}
	changes, err := o.checkAll(who, members)
	if err != nil {
		return View{}, err
	}
	if err := pinned(ctx, o.api.Store().Pins, o.api.Settings(), turnsOff(o.api.Settings(), changes)); err != nil {
		return View{}, o.readFailed(err)
	}
	tag, err := service.IfMatch(values)
	if err != nil {
		return View{}, err
	}
	stored := func(ctx context.Context) (config.Stored, error) {
		st, err := o.storedState(ctx)
		if err != nil {
			return st, err
		}
		for _, c := range changes {
			to := st.Settings
			if c.row {
				to = st.MirrorRows
			}
			if c.text == "" {
				delete(to, c.key.Path)
			} else {
				to[c.key.Path] = c.text
			}
		}
		return st, nil
	}
	write := func(old, next *config.Settings) error {
		if viewOf(old).ETag != tag {
			return service.NewProblem(service.ProblemPreconditionFailed, "the settings changed since they were "+
				"read; read them again and decide again")
		}
		if err := checkReasons(old, next, members); err != nil {
			return err
		}
		return o.write(ctx, who, old, next, changes, members)
	}
	if err := o.api.Apply(ctx, stored, write); err != nil {
		return View{}, err
	}
	return viewOf(o.api.Settings()), nil
}

// checkAll checks every member of a patch. With database.ignore_settings, only a patch that removes values runs.
func (o *Ops) checkAll(who service.APICaller, members []Member) ([]change, error) {
	if o.api.Settings().Database.IgnoreSettings && !removalsOnly(members) {
		return nil, errIgnored
	}
	changes := make([]change, 0, len(members))
	for _, m := range members {
		c, err := o.check(who, m)
		if err != nil {
			return nil, err
		}
		changes = append(changes, c)
	}
	return changes, nil
}

// storedState reads the settings and the private namespaces of the database.
func (o *Ops) storedState(ctx context.Context) (config.Stored, error) {
	st := o.api.Store()
	return service.StoredState(ctx, st.Settings, st.Namespaces)
}

// check checks one member: a key of the config reference that the database can hold, the scope of its table, not
// set by the file, on a mirror in force, and a value of the type of the key.
func (o *Ops) check(who service.APICaller, m Member) (change, error) {
	k, err := config.ParseKey(m.Path)
	if err != nil {
		return change{}, service.InvalidBody("a member names no key of the config reference; name a key by its " +
			"path as listSettings shows it, such as policy.cooldown")
	}
	ptr := pointerOf(k)
	if err := checkText(ptr, m.Value); err != nil {
		return change{}, err
	}
	if m.Value == nil && o.api.Settings().Database.IgnoreSettings {
		return o.removal(who, k)
	}
	if err := refusedKey(k, ptr, m.Value); err != nil {
		return change{}, err
	}
	if err := o.api.Require(who, scopeOf(k)); err != nil {
		return change{}, err
	}
	s := o.api.Settings()
	if s.FromFile(k.Path) {
		return change{}, service.NewProblem(service.ProblemSetInFile, k.Path+" is set in the config file, and "+
			"the file wins; change the file and reload it")
	}
	row, err := mirrorRow(s, k, ptr)
	if err != nil {
		return change{}, err
	}
	if m.Value == nil {
		return change{key: k, row: row}, nil
	}
	text, err := config.ValueText(k.Type, m.Value)
	if err != nil {
		return change{}, service.Invalid(ptr, err.Error())
	}
	if row {
		// A string, a bool, or a list of strings always marshals.
		b, _ := json.Marshal(m.Value)
		text = string(b)
	}
	return change{key: k, text: text, row: row}, nil
}

// mirrorRow checks a key of one mirror: the mirror is in force, and for a mirror of the database the key is one of
// its policy or cache table. Those keys are rows of the mirror, and row is true for them; the reload path
// (service.Applier) checks the mirror with them as a start does. Its other keys, such as the upstream, change only through updateMirror, with its
// checks: one path changes each key (docs/concepts/08-api.md).
func mirrorRow(s *config.Settings, k config.Key, ptr string) (row bool, err error) {
	if k.Names[0] != "mirrors" {
		return false, nil
	}
	switch m := s.Mirrors[k.Names[1]]; {
	case m == nil:
		return false, service.Invalid(ptr, "no mirror of this name is in force; add it with createMirror")
	case !m.Database:
		return false, nil
	case k.Table() != "policy" && k.Table() != "cache":
		return false, service.Invalid(ptr, "this mirror was added through the API; change its keys outside "+
			"its policy and cache tables with updateMirror")
	}
	return true, nil
}

// refusedKey refuses a key that updateSettings cannot change: a start setting, a list merged by entry, a path, a
// secret, and a key of a table that no token has the scope of.
func refusedKey(k config.Key, ptr string, v any) error {
	switch {
	case k.Kind == config.KindNode:
		return service.NewProblem(service.ProblemStartSetting, k.Path+" is a start setting of the node and exists "+
			"only in its config file; change the file and restart or reload")
	case k.Type == config.TypeEntries:
		return service.Invalid(ptr, "a list that is merged by entry changes through its own route, such as "+
			"createPrivateNamespace or createPin")
	case k.Type == config.TypePath:
		return service.Invalid(ptr, "a path is set only in the config file")
	case k.Type == config.TypeSecret:
		return secretRefused(ptr, v)
	case scopeOf(k) == "":
		return service.NewProblem(service.ProblemForbidden, k.Path+" needs a scope that no token holds; change "+
			"it in the admin web UI or in the config file")
	}
	return nil
}

// removal checks a member that removes a setting of the database while database.ignore_settings is on: the way
// to remove a row that stops the start, which the file then names (config.LoadStored). Any key of the config
// reference can be removed, also one of a mirror that is not in force; the scope of its table is needed, and a key
// of no table with a scope needs every scope of updateSettings.
func (o *Ops) removal(who service.APICaller, k config.Key) (change, error) {
	scopes := []string{scopeOf(k)}
	if scopes[0] == "" {
		scopes = []string{scopePolicy, scopeMirrors, scopeCache}
	}
	for _, s := range scopes {
		if err := o.api.Require(who, s); err != nil {
			return change{}, err
		}
	}
	return change{key: k}, nil
}

// removalsOnly reports whether every member of a patch removes its value.
func removalsOnly(members []Member) bool {
	for _, m := range members {
		if m.Value != nil {
			return false
		}
	}
	return true
}

// checkText refuses a string, or an entry of a list, that the audit log would refuse (safetext.Check), before
// anything changes: the value goes into the setting.change entry, and a reason or an owner into its fields. The
// answer names the member and quotes nothing of the value.
func checkText(ptr string, v any) error {
	var texts []string
	switch x := v.(type) {
	case string:
		texts = []string{x}
	case []string:
		texts = x
	}
	for _, t := range texts {
		if err := safetext.Check(t, safetext.MaxReason); err != nil {
			return service.Invalid(ptr, "the value has more than "+strconv.Itoa(safetext.MaxReason)+
				" bytes, is not UTF-8, has a control character, or has the form of a token, which the audit log "+
				"refuses")
		}
	}
	return nil
}

// secretRefused refuses a secret: a reference gets secret-reference-refused (api/openapi.yaml, SettingsPatch), and
// a literal secret is refused too, as this version cannot store a secret in the database sealed.
func secretRefused(ptr string, v any) error {
	if s, ok := v.(string); ok && (strings.HasPrefix(s, "file:") || strings.HasPrefix(s, "env:")) {
		return &service.Problem{Code: service.ProblemSecretReference, Detail: "a reference names a file or a " +
			"variable of one node; send the secret, or set the reference in the config file",
			Errors: []service.FieldError{{Pointer: ptr, Message: "a reference is refused"}}}
	}
	// TODO(#240): store a literal secret sealed with the key of the database.
	return service.Invalid(ptr, "this version stores no secret in the database; set the reference in the config "+
		"file")
}

// pointerOf is the JSON pointer of the member of k (RFC 6901, section 3). A path with a name in quotes, such as a
// package name, gets no pointer: the name is text of the client.
func pointerOf(k config.Key) string {
	if strings.Contains(k.Path, `"`) {
		return ""
	}
	return "/" + strings.ReplaceAll(strings.ReplaceAll(k.Path, "~", "~0"), "/", "~1")
}

// write stores the changes and writes the setting.change entry with every key whose value in force changed, in
// one transaction. A patch that changes no value and removes no row is refused with invalid-request. A cache.mode that turns off on a mirror with pins gets pinned, which names the pins.
func (o *Ops) write(ctx context.Context, who service.APICaller, old, next *config.Settings, changes []change,
	members []Member) error {
	var reason string
	for _, m := range members {
		if s, ok := m.Value.(string); ok && strings.HasSuffix(m.Path, "policy.reason") {
			reason = s
		}
	}
	diff := config.Diff(old, next)
	inDiff := map[string]bool{}
	for _, d := range diff {
		inDiff[d.Key] = true
	}
	return o.api.Change(ctx, func(tx *store.Agreed) error {
		if err := checkPins(ctx, tx, old, next); err != nil {
			return err
		}
		ev := audit.Event{Kind: audit.SettingChange, Reason: reason}
		for _, d := range diff {
			ev.Changes = append(ev.Changes, audit.Change{Key: d.Key, Old: d.Old, New: d.New})
		}
		for _, c := range changes {
			removed, err := o.store(ctx, tx, who, c, reason, mirrorType(next, c.key))
			if err != nil {
				return err
			}
			// A removed row that was not in force, with database.ignore_settings or of a mirror that is not in
			// force, changes no value in force; the entry still names it.
			if removed != "" && !inDiff[c.key.Path] {
				ev.Changes = append(ev.Changes, audit.Change{Key: c.key.Path, Old: removed, New: "not set"})
			}
		}
		if len(ev.Changes) == 0 {
			// An entry that names no change would record nothing; the transaction rolls back the rows it wrote.
			return service.InvalidBody("the patch changes nothing: every key already has this value; send the " +
				"keys to change")
		}
		if err := o.api.AppendAuditParts(ctx, tx, who, ev); err != nil {
			return err
		}
		// Each setting that the change opens anew gets the entry and the alert that a reload writes for it
		// (docs/concepts/07-configuration.md).
		for _, op := range config.NewlyOpened(old, next) {
			if err := o.api.AppendOpened(ctx, tx, who, op); err != nil {
				return err
			}
		}
		return nil
	})
}

// store saves or removes one setting in the transaction tx. For a removal it returns the value of the row it
// removed, or "" when there was none.
func (o *Ops) store(ctx context.Context, tx *store.Agreed, who service.APICaller, c change, reason, typ string) (
	string, error) {
	if c.text != "" {
		return "", tx.SetSetting(ctx, store.Setting{Key: c.key.Path, Value: c.text, Reason: reason,
			ChangedBy: who.AuditActor().String(), ChangedAt: o.api.Now(), MirrorType: typ})
	}
	rows, err := tx.Settings(ctx)
	if err != nil {
		return "", err
	}
	for _, r := range rows {
		if r.Key == c.key.Path {
			return r.Value, tx.DeleteSetting(ctx, c.key.Path)
		}
	}
	// A merge patch removes a member that is not there without a word (RFC 7396, section 2).
	return "", nil
}

// mirrorType returns the package type of the mirror of k in the settings s, for a key of one mirror; "" for any
// other key. The row of the setting keeps it, so the setting never applies to a later mirror of another type.
func mirrorType(s *config.Settings, k config.Key) string {
	if k.Names[0] != "mirrors" {
		return ""
	}
	if m := s.Mirrors[k.Names[1]]; m != nil {
		return m.Type
	}
	return ""
}

// checkPins refuses a cache.mode that turns off on a mirror with pins, of the file or of the database
// (docs/concepts/09-storage-and-cache.md): such a mirror stores nothing to pin.
func checkPins(ctx context.Context, tx *store.Agreed, old, next *config.Settings) error {
	var off []string
	for name := range next.Mirrors {
		if next.CacheMode(name) == "off" && old.CacheMode(name) != "off" {
			off = append(off, name)
		}
	}
	return pinned(ctx, tx.Pins, old, off)
}

// pinned returns pinned for the first of the mirrors that holds a pin of the file s or of the database.
func pinned(ctx context.Context, rows func(context.Context, string) ([]store.Pin, error), s *config.Settings,
	mirrors []string) error {
	slices.Sort(mirrors)
	for _, name := range mirrors {
		var held []string
		for _, p := range s.Pins {
			if p.Mirror == name {
				held = append(held, p.Package)
			}
		}
		list, err := rows(ctx, name)
		if err != nil {
			return err
		}
		for _, p := range list {
			held = append(held, p.Package)
		}
		if len(held) > 0 {
			slices.Sort(held)
			return service.NewProblem(service.ProblemPinned, "cache.mode off on mirror "+name+" would drop "+
				"its pins of "+strings.Join(slices.Compact(held), ", ")+"; remove the pins first")
		}
	}
	return nil
}

// turnsOff returns the mirrors of s whose cache.mode a change to "off" can turn off: the mirror of a key of a
// mirror, or every mirror for the global key.
func turnsOff(s *config.Settings, changes []change) []string {
	var out []string
	for _, c := range changes {
		names := c.key.Names
		if c.text != `"off"` || names[len(names)-1] != "mode" || c.key.Table() != "cache" {
			continue
		}
		for name := range s.Mirrors {
			if s.CacheMode(name) != "off" && (names[0] == "cache" || names[1] == name) {
				out = append(out, name)
			}
		}
	}
	return out
}
