// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package pins holds the operations of the admin API on pins (docs/concepts/09-storage-and-cache.md, "Pins";
// docs/concepts/08-api.md). A pin names a package or one version in one mirror; the cleanup run never evicts a blob
// it names. A pin fetches nothing and changes no decision. A pin of the config file is read only; a pin of the
// database is added and removed, never edited, and never gets the id of a removed one. A mirror whose cache.mode is
// off stores nothing, so it takes no pin.
package pins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/entries"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The scopes of docs/concepts/05-roles-and-auth.md and decision 0064.
const (
	scopeWrite = "cache.write"
	scopeRead  = "settings.read"
)

// The sources of a pin.
const (
	SourceFile     = entries.SourceFile
	SourceDatabase = entries.SourceDatabase
)

// ListParams are the query parameters of listPins.
var ListParams = []string{"mirror", "prefix", "limit", "cursor"}

// Path is the path of the pin id, for Location and for existing.
func Path(id string) string { return "/api/v1/pins/" + id }

// View is a pin as the admin API shows it (Pin of api/openapi.yaml). A pin of the config file has no PinnedBy and
// no PinnedAt. Package is the name as the client of the package type compares it, for a pin of the file as well.
type View struct {
	ID, Mirror, Package, Version string
	Source, PinnedBy             string
	PinnedAt                     time.Time
	// ETag is the strong entity tag of the pin, quoted, for If-Match.
	ETag string
}

// canon is the answer of getPin without its etag, member by member as the admin API writes it, so the ETag is the
// first 32 hex digits of the sha256 of that answer (docs/concepts/08-api.md, "Changes").
type canon struct {
	ID       string `json:"id"`
	Mirror   string `json:"mirror"`
	Package  string `json:"package"`
	Version  string `json:"version,omitempty"`
	Source   string `json:"source"`
	PinnedBy string `json:"pinned_by,omitempty"`
	PinnedAt string `json:"pinned_at,omitempty"`
}

func (v *View) seal() {
	c := canon{ID: v.ID, Mirror: v.Mirror, Package: v.Package, Version: v.Version, Source: v.Source,
		PinnedBy: v.PinnedBy}
	if !v.PinnedAt.IsZero() {
		c.PinnedAt = v.PinnedAt.UTC().Format(time.RFC3339)
	}
	// A struct of strings always marshals.
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	v.ETag = `"` + hex.EncodeToString(sum[:16]) + `"`
}

func dbView(p store.Pin) View {
	v := View{ID: strconv.FormatInt(p.ID, 10), Mirror: p.Mirror, Package: p.Package, Version: p.Version,
		Source: SourceDatabase, PinnedBy: p.PinnedBy, PinnedAt: p.PinnedAt}
	v.seal()
	return v
}

// filePin is a pin of the config file with its key; the key is empty when the rules of the package type refuse
// the pin.
type filePin struct {
	view View
	key  string
}

// fromFile returns the pins of the config file. The id of each is "f" and the first 32 hex digits of the sha256 of
// its mirror, package, and version as the file writes them, so it is the same on every read and every node.
func fromFile(s *config.Settings) []filePin {
	out := make([]filePin, 0, len(s.Pins))
	for _, p := range s.Pins {
		sum := sha256.Sum256([]byte(strings.Join([]string{"pin", p.Mirror, p.Package, p.Version}, "\x00")))
		v := View{ID: "f" + hex.EncodeToString(sum[:16]), Mirror: p.Mirror, Package: p.Package, Version: p.Version,
			Source: SourceFile}
		var key string
		if mc := s.Mirrors[p.Mirror]; mc != nil {
			if n, k, err := keyOf(mc.Type, p.Mirror, p.Package, p.Version); err == nil {
				v.Package, key = n, k
			}
		}
		v.seal()
		out = append(out, filePin{view: v, key: key})
	}
	return out
}

// keyOf checks a name and a version by the rules of the package type typ and returns the name in its normal form
// and the key that two pins of the same package and version share.
func keyOf(typ, mirror, pkg, version string) (string, string, error) {
	r, ok := entries.RulesOf(typ)
	if !ok {
		return "", "", service.Invalid("/mirror", "mirror has no adapter for the package type of this mirror")
	}
	if strings.Contains(pkg, "*") {
		return "", "", service.Invalid("/package", "a pin names one package, never a prefix")
	}
	n, err := r.Normalize(pkg)
	if err != nil {
		return "", "", service.Invalid("/package", "not a package name of this package type")
	}
	vk := ""
	if version != "" {
		if vk, err = r.ExactKey(version); err != nil {
			return "", "", service.Invalid("/version", "not a version of this package type")
		}
	}
	return n, strings.Join([]string{mirror, n, vk}, "\x00"), nil
}

// Ops are the operations on pins.
type Ops struct {
	api *service.API
}

// New returns the operations on the API part of the core.
func New(api *service.API) *Ops { return &Ops{api: api} }

var errNoPin = service.NewProblem(service.ProblemNotFound, "no pin has this id; list the pins for their ids")

// parseID reads the id of a pin: the number of a pin of the database, or the id of a pin of the file, which starts
// with "f".
func parseID(raw string) (id int64, file bool, err error) {
	if !service.IDPattern.MatchString(raw) {
		return 0, false, service.Invalid("id", "an id is 1 to 64 characters A to Z, a to z, 0 to 9, _, and -")
	}
	if strings.HasPrefix(raw, "f") {
		return 0, true, nil
	}
	id, perr := strconv.ParseInt(raw, 10, 64)
	if perr != nil || id < 1 {
		return 0, false, errNoPin
	}
	return id, false, nil
}

// find returns the pin rawID, from the config file or the database.
func (o *Ops) find(ctx context.Context, rawID string) (View, error) {
	id, file, err := parseID(rawID)
	if err != nil {
		return View{}, err
	}
	if file {
		for _, f := range fromFile(o.api.Settings()) {
			if f.view.ID == rawID {
				return f.view, nil
			}
		}
		return View{}, errNoPin
	}
	p, err := o.api.Store().Pin(ctx, id)
	if err != nil {
		return View{}, o.api.ReadFailed("the pin", err)
	}
	return dbView(p), nil
}

// Get returns one pin (getPin).
func (o *Ops) Get(ctx context.Context, who service.APICaller, rawID string) (View, error) {
	if err := o.api.Require(who, scopeRead, scopeWrite); err != nil {
		return View{}, err
	}
	return o.find(ctx, rawID)
}

// List returns one page of the pins of the config file and the database (listPins), sorted by mirror, package,
// and version.
func (o *Ops) List(ctx context.Context, who service.APICaller, q service.Query) (service.Page[View], error) {
	if err := o.api.Require(who, scopeRead, scopeWrite); err != nil {
		return service.Page[View]{}, err
	}
	mirror, err := q.Text("mirror", 63, service.MirrorNamePattern)
	if err != nil {
		return service.Page[View]{}, err
	}
	prefix, err := q.Text("prefix", service.MaxNameFilter, nil)
	if err != nil {
		return service.Page[View]{}, err
	}
	page, err := q.Page(service.MaxPageSize, strings.Join([]string{"pins", mirror, prefix}, "|"))
	if err != nil {
		return service.Page[View]{}, err
	}
	rows, err := o.api.Store().Pins(ctx, "")
	if err != nil {
		return service.Page[View]{}, o.api.ReadFailed("the pins", err)
	}
	var views []View
	for _, f := range fromFile(o.api.Settings()) {
		views = append(views, f.view)
	}
	for _, p := range rows {
		views = append(views, dbView(p))
	}
	var items []service.Sorted[View]
	for _, v := range views {
		if !service.Keep(mirror, v.Mirror) || !strings.HasPrefix(v.Package, prefix) {
			continue
		}
		key := service.SortKey(v.Mirror+"\x00"+v.Package+"\x00"+v.Version, time.Time{})
		items = append(items, service.Sorted[View]{Key: key, ID: v.ID, Item: v})
	}
	return service.PageOf(o.api, items, false, page)
}

// Request is the body of createPin as the client sent it; Create checks it.
type Request struct {
	Mirror, Package, Version string
}

var errIgnored = service.NewProblem(service.ProblemSettingsIgnored, "database.ignore_settings is true, so the pins "+
	"of the database are not used and cannot change; change the config file and reload it")

// errModeOff is a pin on a mirror that stores nothing.
var errModeOff = service.NewProblem(service.ProblemPinned, `the cache.mode of this mirror is "off", so it stores `+
	"nothing to pin; change the mode first")

// check checks the body of a create: texts the audit log takes, a mirror that exists and stores files, and a name
// and a version that the client of the package type can ask for. It returns the name in its normal form and the
// key of the pin.
func (o *Ops) check(req Request) (string, string, error) {
	for _, f := range []struct{ name, v string }{{"package", req.Package}, {"version", req.Version}} {
		if err := audit.CheckField(f.name, f.v); err != nil {
			return "", "", service.Invalid("/"+f.name, err.Error())
		}
	}
	s := o.api.Settings()
	mc := s.Mirrors[req.Mirror]
	switch {
	case req.Mirror == "" || req.Package == "":
		return "", "", service.Invalid("/package", "required: mirror and package")
	case mc == nil:
		return "", "", service.NewProblem(service.ProblemNotFound, "no mirror of this name exists; check the name")
	case s.CacheMode(req.Mirror) == "off":
		return "", "", errModeOff
	}
	return keyOf(mc.Type, req.Mirror, req.Package, req.Version)
}

// Create adds a pin (createPin). body decodes the request after the check of the scope. A pin that the config file
// or the database holds already is not added twice.
func (o *Ops) Create(ctx context.Context, who service.APICaller, body func(*Request) error) (View, error) {
	if err := o.api.Require(who, scopeWrite); err != nil {
		return View{}, err
	}
	var req Request
	if err := body(&req); err != nil {
		return View{}, err
	}
	name, key, err := o.check(req)
	if err != nil {
		return View{}, err
	}
	if o.api.Settings().Database.IgnoreSettings {
		return View{}, errIgnored
	}
	for _, f := range fromFile(o.api.Settings()) {
		if f.key == key {
			return View{}, service.NewProblem(service.ProblemSetInFile, "the config file holds this pin already, "+
				"and the pin of the file counts; change the file and reload it")
		}
	}
	typ := o.api.Settings().Mirrors[req.Mirror].Type
	row := store.Pin{Mirror: req.Mirror, Type: typ, Package: name, Version: req.Version,
		PinnedBy: audit.Token(who.TokenID()).String(), PinnedAt: o.api.Now()}
	var out store.Pin
	// The lock of the reloads keeps updateSettings and a reload from turning the cache off between the check of the
	// mode in force and the commit of the pin.
	err = o.api.Hold(ctx, func(s *config.Settings) error {
		if mc := s.Mirrors[req.Mirror]; mc == nil || mc.Type != typ {
			return service.NewProblem(service.ProblemNotFound, "no mirror of this name exists; check the name")
		}
		if s.CacheMode(req.Mirror) == "off" {
			return errModeOff
		}
		return o.api.Change(ctx, func(tx *store.Agreed) error {
			if err := o.admit(ctx, tx, req.Mirror, typ, key); err != nil {
				return err
			}
			if out, err = tx.AddPin(ctx, row); err != nil {
				return err
			}
			return o.api.AppendAudit(ctx, tx, who, audit.Event{Kind: audit.CachePin, Mirror: out.Mirror,
				Package: out.Package, Version: out.Version,
				Notes: []audit.Note{{Name: "pin", Value: strconv.FormatInt(out.ID, 10)}}})
		})
	})
	if err != nil {
		return View{}, err
	}
	return dbView(out), nil
}

// admit refuses, in the transaction of a create, a pin that the database holds already and a mirror whose list is
// full.
func (o *Ops) admit(ctx context.Context, tx *store.Agreed, mirror, typ, key string) error {
	rows, err := tx.Pins(ctx, mirror)
	if err != nil {
		return err
	}
	for _, p := range rows {
		if _, k, err := keyOf(typ, p.Mirror, p.Package, p.Version); err == nil && k == key && p.Type == typ {
			return &service.Problem{Code: service.ProblemAlreadyExists, Existing: Path(strconv.FormatInt(p.ID, 10)),
				Detail: "a pin for this package and version exists already; read it at the path in existing"}
		}
	}
	if len(rows) >= o.api.MaxEntries() {
		return service.NewProblem(service.ProblemTooManyEntries, "the mirror holds "+
			strconv.Itoa(o.api.MaxEntries())+" pins; remove one first, or pin the whole package")
	}
	return nil
}

// Delete removes a pin of the database (deletePin). values are the If-Match headers: the change happens only when
// the pin still has that ETag.
func (o *Ops) Delete(ctx context.Context, who service.APICaller, rawID string, values []string) error {
	if err := o.api.Require(who, scopeWrite); err != nil {
		return err
	}
	tag, err := service.IfMatch(values)
	if err != nil {
		return err
	}
	id, file, err := parseID(rawID)
	if err != nil {
		return err
	}
	if file {
		if _, err := o.find(ctx, rawID); err != nil {
			return err
		}
		return service.NewProblem(service.ProblemSetInFile, "the pin is in the config file, so it is read only; "+
			"remove it from the file and reload it")
	}
	if o.api.Settings().Database.IgnoreSettings {
		return errIgnored
	}
	return o.api.Change(ctx, func(tx *store.Agreed) error {
		p, err := tx.Pin(ctx, id)
		if err != nil {
			return o.api.ReadFailed("the pin", err)
		}
		if dbView(p).ETag != tag {
			return service.NewProblem(service.ProblemPreconditionFailed, "the pin changed since it was read; read "+
				"it again and decide again")
		}
		if err := tx.RemovePin(ctx, id); err != nil {
			return err
		}
		return o.api.AppendAudit(ctx, tx, who, audit.Event{Kind: audit.CacheUnpin, Mirror: p.Mirror,
			Package: p.Package, Version: p.Version,
			Notes: []audit.Note{{Name: "pin", Value: strconv.FormatInt(p.ID, 10)}}})
	})
}
