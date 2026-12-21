// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The deny entries and the allow entries of the admin API (docs/concepts/04-policy-model.md, "Entries and
// exemptions"; docs/concepts/08-api.md, "Changes"). An entry of the config file is read only; an entry of the
// database is added and removed, never edited. The core reads the entries of the database on every package
// request, so a change is in force from the next request.

// EntryList names the deny entries or the allow entries.
type EntryList = store.EntryList

// The two lists of entries.
const (
	DenyList  = store.DenyEntries
	AllowList = store.AllowEntries
)

// The sources of an entry.
const (
	SourceFile     = "file"
	SourceDatabase = "database"
)

// EntryListParams are the query parameters of listDenyEntries and listAllowEntries.
var EntryListParams = []string{"type", "mirror", "prefix", "source", "sort", "limit", "cursor"}

// EntryView is a deny or an allow entry as the admin API shows it (DenyEntry of api/openapi.yaml). Exactly one of
// Type and Mirror is set. An entry of the config file has no CreatedBy and no CreatedAt.
type EntryView struct {
	ID, Type, Mirror         string
	Package, Version, Reason string
	Source, CreatedBy        string
	CreatedAt                time.Time
	// ETag is the strong entity tag of the entry, quoted, for If-Match.
	ETag string
}

// EntryRequest is the body of createDenyEntry and createAllowEntry as the client sent it; CreateEntry checks it.
type EntryRequest struct {
	Type, Mirror, Package, Version, Reason string
}

// entrySpec is what tells the two lists apart: their scopes (docs/concepts/05-roles-and-auth.md: every deny entry
// needs packages.block, every allow entry policy.write), their audit kinds, and their path.
type entrySpec struct {
	name        string
	read        []string
	write       string
	add, remove audit.Kind
	path        string
}

func specOf(list EntryList) entrySpec {
	if list == AllowList {
		return entrySpec{"allow", []string{"settings.read", "policy.write"}, "policy.write", audit.PolicyAllow,
			audit.PolicyAllowRemove, "/api/v1/allow-entries/"}
	}
	return entrySpec{"deny", []string{"settings.read", "packages.block"}, "packages.block", audit.PolicyDeny,
		audit.PolicyDenyRemove, "/api/v1/deny-entries/"}
}

// EntryPath is the path of the entry id of list.
func EntryPath(list EntryList, id string) string { return specOf(list).path + id }

// entryCanon is the answer of the GET of one entry without its etag, member by member as the admin API writes it,
// so the ETag is the first 32 hex digits of the sha256 of that answer (docs/concepts/08-api.md, "Changes").
type entryCanon struct {
	ID        string `json:"id"`
	Type      string `json:"type,omitempty"`
	Mirror    string `json:"mirror,omitempty"`
	Package   string `json:"package"`
	Version   string `json:"version,omitempty"`
	Reason    string `json:"reason"`
	Source    string `json:"source"`
	CreatedBy string `json:"created_by,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
}

// seal sets the ETag of v from its other fields.
func (v *EntryView) seal() {
	c := entryCanon{ID: v.ID, Type: v.Type, Mirror: v.Mirror, Package: v.Package, Version: v.Version,
		Reason: v.Reason, Source: v.Source, CreatedBy: v.CreatedBy}
	if !v.CreatedAt.IsZero() {
		c.CreatedAt = v.CreatedAt.UTC().Format(time.RFC3339)
	}
	// A struct of strings always marshals.
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	v.ETag = `"` + hex.EncodeToString(sum[:16]) + `"`
}

// place sets Type or Mirror by the level of an entry.
func (v *EntryView) place(level, scope string) {
	if level == store.LevelMirror {
		v.Mirror = scope
		return
	}
	v.Type = scope
}

func dbView(e store.PolicyEntry) EntryView {
	v := EntryView{ID: strconv.FormatInt(e.ID, 10), Package: e.Package, Version: e.Version, Reason: e.Reason,
		Source: SourceDatabase, CreatedBy: e.CreatedBy, CreatedAt: e.CreatedAt}
	v.place(e.Level, e.Scope)
	v.seal()
	return v
}

// fileEntry is an entry of the config file with its key (see entryKey); the key is empty when the rules of the
// package type refuse the entry, which then stopped the start already.
type fileEntry struct {
	view EntryView
	key  string
}

// fileEntries returns the entries of list in the config file. The id of each is "f" and the first 32 hex digits of
// the sha256 of its list, level, scope, package, and version, so it is the same on every read and every node.
func (a *API) fileEntries(list EntryList) []fileEntry {
	var out []fileEntry
	add := func(level, scope, typ string, p config.Policy) {
		rules := p.Deny
		if list == AllowList {
			rules = p.Allow
		}
		for _, r := range rules {
			sum := sha256.Sum256([]byte(strings.Join([]string{specOf(list).name, level, scope, r.Package, r.Version},
				"\x00")))
			v := EntryView{ID: "f" + hex.EncodeToString(sum[:16]), Package: r.Package, Version: r.Version,
				Reason: r.Reason, Source: SourceFile}
			v.place(level, scope)
			v.seal()
			key, _, _ := entryKey(list, level, scope, typ, policy.Entry{Package: r.Package, Version: r.Version,
				Reason: r.Reason})
			out = append(out, fileEntry{view: v, key: key})
		}
	}
	for name, ts := range a.settings.Types {
		if ts != nil {
			add(store.LevelType, name, name, ts.Policy)
		}
	}
	for name, mc := range a.settings.Mirrors {
		if mc != nil {
			add(store.LevelMirror, name, mc.Type, mc.Policy)
		}
	}
	return out
}

// entryKey is what two entries of one list share when they decide the same: the level, the scope, the name in its
// normal form, and the version as its key (docs/concepts/04-policy-model.md). An error is an entry that the rules
// of the package type typ refuse. The entry comes back in the form the policy compares.
func entryKey(list EntryList, level, scope, typ string, e policy.Entry) (string, policy.Entry, error) {
	rules, ok := rulesByType[typ]
	if !ok {
		return "", policy.Entry{}, invalid("/type", "mirror has no adapter for this package type, so an entry for it decides "+
			"nothing; use go, npm, pypi, cargo, maven, or nuget")
	}
	n, err := policy.NormalizeEntry(rules.normalize, rules.denyKey, rules.exactKey, e, list == DenyList)
	var ee *policy.EntryError
	if errors.As(err, &ee) {
		return "", policy.Entry{}, invalid("/"+ee.Field, ee.Message)
	}
	if err != nil {
		return "", policy.Entry{}, err
	}
	return strings.Join([]string{level, scope, n.Package, n.Version}, "\x00"), n, nil
}

// newEntry is a checked request: the row to store, the package type of its scope, and its key.
type newEntry struct {
	row      store.PolicyEntry
	typ, key string
}

// checkEntry checks the body of a create: exactly one of type and mirror, a package type with an adapter or a
// mirror that exists, texts the audit log takes, and a name and a version that the client of the package type can
// ask for. The name is stored in its normal form; the version as the client sent it.
func (a *API) checkEntry(list EntryList, req EntryRequest) (newEntry, error) {
	in := newEntry{row: store.PolicyEntry{Level: store.LevelType, Scope: req.Type, Version: req.Version,
		Reason: req.Reason}, typ: req.Type}
	switch {
	case (req.Type == "") == (req.Mirror == ""):
		return newEntry{}, invalid("/type", "name exactly one of type and mirror")
	case req.Mirror != "":
		mc := a.settings.Mirrors[req.Mirror]
		if mc == nil {
			return newEntry{}, invalid("/mirror", "no mirror of this name exists; check the name")
		}
		in.row.Level, in.row.Scope, in.typ = store.LevelMirror, req.Mirror, mc.Type
	}
	for _, f := range []struct{ name, v string }{{"package", req.Package}, {"version", req.Version},
		{"reason", req.Reason}} {
		if err := audit.CheckField(f.name, f.v); err != nil {
			return newEntry{}, invalid("/"+f.name, err.Error())
		}
	}
	e := policy.Entry{Package: req.Package, Version: req.Version, Reason: req.Reason}
	key, n, err := entryKey(list, in.row.Level, in.row.Scope, in.typ, e)
	if err != nil {
		return newEntry{}, err
	}
	in.key, in.row.Package = key, n.Package
	return in, nil
}

// parseEntryID reads the id of an entry: the number of an entry of the database, or the id of an entry of the
// config file, which starts with "f".
func parseEntryID(raw string) (id int64, file bool, err error) {
	if !jobIDPattern.MatchString(raw) {
		return 0, false, invalid("id", "an id is 1 to 64 characters A to Z, a to z, 0 to 9, _, and -")
	}
	if strings.HasPrefix(raw, "f") {
		return 0, true, nil
	}
	id, perr := strconv.ParseInt(raw, 10, 64)
	if perr != nil || id < 1 {
		return 0, false, errNoEntry
	}
	return id, false, nil
}

var errNoEntry = NewProblem(ProblemNotFound, "no entry has this id; list the entries for their ids")

// findEntry returns the entry rawID of list, from the config file or the database.
func (a *API) findEntry(ctx context.Context, list EntryList, rawID string) (EntryView, error) {
	id, file, err := parseEntryID(rawID)
	if err != nil {
		return EntryView{}, err
	}
	if file {
		for _, f := range a.fileEntries(list) {
			if f.view.ID == rawID {
				return f.view, nil
			}
		}
		return EntryView{}, errNoEntry
	}
	e, err := a.st.PolicyEntry(ctx, list, id)
	if err != nil {
		return EntryView{}, a.readFailed("the entry", err)
	}
	return dbView(e), nil
}

// GetEntry returns one deny or allow entry (getDenyEntry, getAllowEntry).
func (a *API) GetEntry(ctx context.Context, who APICaller, list EntryList, rawID string) (EntryView, error) {
	if err := a.Require(who, specOf(list).read...); err != nil {
		return EntryView{}, err
	}
	return a.findEntry(ctx, list, rawID)
}

// errIgnored is a change while database.ignore_settings makes the config file the whole truth.
var errIgnored = NewProblem(ProblemSettingsIgnored, "database.ignore_settings is true, so the entries of the "+
	"database are not used and cannot change; change the config file and reload it")

// CreateEntry adds a deny or an allow entry (createDenyEntry, createAllowEntry). body decodes the request after the
// check of the scope. An entry that the config file or the database holds already is not added twice.
func (a *API) CreateEntry(ctx context.Context, who APICaller, list EntryList, body func(*EntryRequest) error) (
	EntryView, error) {
	spec := specOf(list)
	if err := a.Require(who, spec.write); err != nil {
		return EntryView{}, err
	}
	var req EntryRequest
	if err := body(&req); err != nil {
		return EntryView{}, err
	}
	in, err := a.checkEntry(list, req)
	if err != nil {
		return EntryView{}, err
	}
	if a.settings.Database.IgnoreSettings {
		return EntryView{}, errIgnored
	}
	for _, f := range a.fileEntries(list) {
		if f.key == in.key {
			return EntryView{}, NewProblem(ProblemSetInFile, "the config file holds this entry already, and "+
				"the entry of the file counts; change the file and reload it")
		}
	}
	in.row.CreatedBy, in.row.CreatedAt = audit.Token(who.TokenID()).String(), a.now().UTC()
	var out store.PolicyEntry
	err = a.change(ctx, func(tx *store.Agreed) error {
		if err := sameEntry(ctx, tx, list, in); err != nil {
			return err
		}
		if out, err = tx.AddPolicyEntry(ctx, list, in.row); err != nil {
			return err
		}
		return a.logEntry(ctx, tx, who, spec.add, out, req.Reason)
	})
	if err != nil {
		return EntryView{}, err
	}
	return dbView(out), nil
}

// sameEntry returns already-exists with the path of an entry of the database that has the key of in.
func sameEntry(ctx context.Context, tx *store.Agreed, list EntryList, in newEntry) error {
	ofType, mirror := in.row.Scope, ""
	if in.row.Level == store.LevelMirror {
		ofType, mirror = "", in.row.Scope
	}
	rows, err := tx.PolicyEntries(ctx, list, ofType, mirror)
	if err != nil {
		return err
	}
	for _, e := range rows {
		key, _, err := entryKey(list, e.Level, e.Scope, in.typ, policy.Entry{Package: e.Package, Version: e.Version,
			Reason: e.Reason})
		if err == nil && key == in.key {
			id := strconv.FormatInt(e.ID, 10)
			return &Problem{Code: ProblemAlreadyExists, Existing: EntryPath(list, id),
				Detail: "an entry for this package and version exists already; read it at the path in existing"}
		}
	}
	return nil
}

// DeleteEntry removes a deny or an allow entry of the database (deleteDenyEntry, deleteAllowEntry). values are the
// If-Match headers: the change happens only when the entry still has that ETag.
func (a *API) DeleteEntry(ctx context.Context, who APICaller, list EntryList, rawID string, values []string) error {
	spec := specOf(list)
	if err := a.Require(who, spec.write); err != nil {
		return err
	}
	tag, err := ifMatch(values)
	if err != nil {
		return err
	}
	id, file, err := parseEntryID(rawID)
	if err != nil {
		return err
	}
	if file {
		if _, err := a.findEntry(ctx, list, rawID); err != nil {
			return err
		}
		return NewProblem(ProblemSetInFile, "the entry is in the config file, so it is read only; remove it "+
			"from the file and reload it")
	}
	if a.settings.Database.IgnoreSettings {
		return errIgnored
	}
	return a.change(ctx, func(tx *store.Agreed) error {
		e, err := tx.PolicyEntry(ctx, list, id)
		if err != nil {
			return a.readFailed("the entry", err)
		}
		if dbView(e).ETag != tag {
			return NewProblem(ProblemPreconditionFailed, "the entry changed since it was read; read it again "+
				"and decide again")
		}
		if err := tx.RemovePolicyEntry(ctx, list, id); err != nil {
			return err
		}
		return a.logEntry(ctx, tx, who, spec.remove, e, "")
	})
}

// logEntry appends the audit log entry of a change of e by who, in the transaction of the change.
func (a *API) logEntry(ctx context.Context, tx *store.Agreed, who APICaller, kind audit.Kind, e store.PolicyEntry,
	reason string) error {
	port := audit.AdminPort
	if who.port == UserAPIPort {
		port = audit.UserPort
	}
	ev := audit.Event{Time: a.now().UTC(), Kind: kind, Actor: audit.Token(who.TokenID()), Port: port,
		Address: clientAddress(ctx), Package: e.Package, Version: e.Version, Reason: reason,
		Notes: []audit.Note{{Name: "entry", Value: strconv.FormatInt(e.ID, 10)}}}
	if e.Level == store.LevelMirror {
		ev.Mirror = e.Scope
	} else {
		ev.Notes = append(ev.Notes, audit.Note{Name: "type", Value: e.Scope})
	}
	_, err := a.log.Append(ctx, tx.AuditLog(), ev)
	return err
}

// entryFilter holds the query of a list of entries.
type entryFilter struct {
	typ, mirror, prefix, source, sort string
}

func entryFilters(q Query) (entryFilter, error) {
	var f entryFilter
	var err error
	if f.typ, err = q.Enum("type", "", "go", "pypi", "npm", "oci", "cargo", "maven", "nuget", "rpm", "apt", "apk",
		"pacman"); err != nil {
		return f, err
	}
	if f.mirror, err = q.Text("mirror", 63, mirrorNamePattern); err != nil {
		return f, err
	}
	if f.typ != "" && f.mirror != "" {
		return f, invalid("mirror", "an entry is on a package type or on a mirror; filter by one of them")
	}
	if f.prefix, err = q.Text("prefix", maxPrefix, nil); err != nil {
		return f, err
	}
	if f.source, err = q.Enum("source", "", SourceFile, SourceDatabase); err != nil {
		return f, err
	}
	f.sort, err = q.Enum("sort", "package", "package", "-package", "created_at", "-created_at")
	return f, err
}

func (f entryFilter) keeps(v EntryView) bool {
	return keep(f.typ, v.Type) && keep(f.mirror, v.Mirror) && keep(f.source, v.Source) &&
		strings.HasPrefix(v.Package, f.prefix)
}

// ListEntries returns one page of the deny or allow entries of the config file and the database
// (listDenyEntries, listAllowEntries).
func (a *API) ListEntries(ctx context.Context, who APICaller, list EntryList, q Query) (Page[EntryView], error) {
	spec := specOf(list)
	if err := a.Require(who, spec.read...); err != nil {
		return Page[EntryView]{}, err
	}
	f, err := entryFilters(q)
	if err != nil {
		return Page[EntryView]{}, err
	}
	page, err := q.Page(MaxPageSize, strings.Join([]string{spec.name, f.typ, f.mirror, f.prefix, f.source, f.sort},
		"|"))
	if err != nil {
		return Page[EntryView]{}, err
	}
	rows, err := a.st.PolicyEntries(ctx, list, "", "")
	if err != nil {
		return Page[EntryView]{}, a.readFailed("the entries", err)
	}
	views := make([]EntryView, 0, len(rows))
	for _, fe := range a.fileEntries(list) {
		views = append(views, fe.view)
	}
	for _, e := range rows {
		views = append(views, dbView(e))
	}
	field, desc := sortOf(f.sort)
	var all []sortable[EntryView]
	for _, v := range views {
		if !f.keeps(v) {
			continue
		}
		key := sortKeyText(v.Package)
		if field == "created_at" {
			key = sortKeyTime(v.CreatedAt)
		}
		all = append(all, sortable[EntryView]{key: key, id: v.ID, item: v})
	}
	return listPage(a, all, desc, page)
}
