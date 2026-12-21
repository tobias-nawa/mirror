// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package packages holds the reads of the packages and versions of a mirror for the user API and the admin API:
// the packages the node holds a record of, the versions of one package with their decisions, one version with its
// files, and the check of many versions at once (docs/concepts/08-api.md; docs/screens/package-detail.md). The
// decisions come from the stored facts, as a request for an exemption gets them: no read asks an upstream. They run
// in the frame of internal/service and write nothing.
package packages

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/entries"
	"github.com/tobias-nawa/mirror/internal/store"
)

// scopeRead is the scope of every read here (docs/concepts/05-roles-and-auth.md).
const scopeRead = "packages.read"

// Ops are the reads of packages and versions.
type Ops struct {
	api *service.API
}

// New returns the reads on the API part of the core.
func New(api *service.API) *Ops { return &Ops{api: api} }

// The query parameters of the operations.
var (
	PackageListParams = []string{"prefix", "sort", "limit", "cursor"}
	PackageParams     = []string{"package"}
	VersionListParams = []string{"package", "result", "sort", "limit", "cursor"}
	VersionParams     = []string{"package", "version"}
)

// PackageView is a package as the API shows it (Package of api/openapi.yaml). MetadataFetched is the latest time
// the node first wrote a record of the package: a publish time, a hash record, or a sight of a version. NewestServed
// is set by getPackage only: a list would decide every version of every package.
type PackageView struct {
	Mirror, Type, Name string
	PrivateNamespace   bool
	MetadataFetched    time.Time
	NewestServed       string
}

var errNoMirror = service.NewProblem(service.ProblemNotFound, "no mirror of this name exists; list the mirrors "+
	"for their names")

var errNoPackage = service.NewProblem(service.ProblemNotFound, "mirror holds no record of this package on this "+
	"mirror; a client that asks for it starts a fetch")

// mirrorOf checks the caller and returns the settings of the mirror; an unknown mirror is not-found.
func (o *Ops) mirrorOf(who service.APICaller, mirror string) (*config.Mirror, entries.Rules, error) {
	if err := o.api.Require(who, scopeRead); err != nil {
		return nil, entries.Rules{}, err
	}
	mc := o.api.Settings().Mirrors[mirror]
	if mc == nil {
		return nil, entries.Rules{}, errNoMirror
	}
	r, _ := entries.RulesOf(mc.Type)
	return mc, r, nil
}

// ListPackages returns one page of the packages that the mirror fetched a file of (listPackages). A prefix compares
// the names as the store holds them, byte by byte. The database pages the list: a mirror holds more packages than one
// call reads.
func (o *Ops) ListPackages(ctx context.Context, who service.APICaller, mirror string, q service.Query) (
	service.Page[PackageView], error) {
	mc, _, err := o.mirrorOf(who, mirror)
	if err != nil {
		return service.Page[PackageView]{}, err
	}
	pq := store.PackageQuery{Mirror: mirror, Type: mc.Type}
	if pq.Prefix, err = q.Text("prefix", service.MaxNameFilter, nil); err != nil {
		return service.Page[PackageView]{}, err
	}
	sort, err := q.Enum("sort", "name", "name", "-name", "metadata_fetched_at", "-metadata_fetched_at")
	if err != nil {
		return service.Page[PackageView]{}, err
	}
	page, err := q.Page(service.MaxPageSize, strings.Join([]string{"packages", mirror, pq.Prefix, sort}, "|"))
	if err != nil {
		return service.Page[PackageView]{}, err
	}
	field, desc := service.SortOf(sort)
	pq.ByFetched, pq.Desc = field == "metadata_fetched_at", desc
	if pq.AfterKey, pq.AfterID, err = after(page, pq.ByFetched); err != nil {
		return service.Page[PackageView]{}, err
	}
	pq.Limit = page.Limit + 1
	rows, err := o.api.Store().MirrorPackages(ctx, pq)
	if err != nil {
		return service.Page[PackageView]{}, o.api.ReadFailed("the packages", err)
	}
	out := service.Page[PackageView]{Items: make([]PackageView, 0, min(len(rows), page.Limit))}
	for _, p := range rows[:min(len(rows), page.Limit)] {
		out.Items = append(out.Items, PackageView{Mirror: mirror, Type: mc.Type, Name: p.Name,
			MetadataFetched: p.LastSeen, PrivateNamespace: o.api.InPrivateNamespace(mirror, p.Name)})
	}
	if len(rows) > page.Limit {
		last := rows[page.Limit-1]
		key := ""
		if pq.ByFetched {
			key = service.SortKeyNumber(last.LastSeen.UnixMicro())
		}
		out.Next = page.Cursor(key, strconv.FormatInt(last.ID, 10))
	}
	return out, nil
}

var errCursor = service.Invalid("cursor", "the cursor is not a next_cursor of this list; start again without a "+
	"cursor")

// after reads the position of the cursor of page: the time of the last package when the list sorts by it, and the
// id of its place. A cursor that the list did not make is invalid-request.
func after(page service.PageRequest, byFetched bool) (key, id int64, err error) {
	k, i, ok := page.Position()
	if !ok {
		return 0, 0, nil
	}
	id, ierr := strconv.ParseInt(i, 10, 64)
	if ierr != nil || id < 1 {
		return 0, 0, errCursor
	}
	if !byFetched {
		if k != "" {
			return 0, 0, errCursor
		}
		return 0, id, nil
	}
	key, kerr := strconv.ParseInt(k, 10, 64)
	if kerr != nil || key < 0 {
		return 0, 0, errCursor
	}
	return key, id, nil
}

// nameID is the id of a name in a cursor: a name can be longer than a cursor holds.
func nameID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

// GetPackage returns one package of the mirror with the newest version that its decision serves now (getPackage).
func (o *Ops) GetPackage(ctx context.Context, who service.APICaller, mirror string, q service.Query) (
	PackageView, error) {
	mc, r, err := o.mirrorOf(who, mirror)
	if err != nil {
		return PackageView{}, err
	}
	name, err := requiredText(q, "package", maxName)
	if err != nil {
		return PackageView{}, err
	}
	pkg, err := o.read(ctx, mc.Type, r, name)
	if err != nil {
		return PackageView{}, err
	}
	if len(pkg.versions) == 0 {
		return PackageView{}, errNoPackage
	}
	v := PackageView{Mirror: mirror, Type: mc.Type, Name: pkg.name, MetadataFetched: pkg.lastSeen,
		PrivateNamespace: o.api.InPrivateNamespace(mirror, pkg.norm)}
	decisions, err := o.decide(ctx, mirror, pkg, pkg.versions)
	if err != nil {
		return PackageView{}, err
	}
	var newest *version
	for i := range pkg.versions {
		cand := &pkg.versions[i]
		if decisions[i].Action == policy.ActionServe && (newest == nil || newer(cand, newest)) {
			newest = cand
		}
	}
	if newest != nil {
		v.NewestServed = newest.name
	}
	return v, nil
}

// newer orders by publish time, and by the natural order of the version where the times are equal or unknown.
func newer(a, b *version) bool {
	if !a.published.Equal(b.published) {
		return a.published.After(b.published)
	}
	return naturalKey(a.key) > naturalKey(b.key)
}

// The bounds of PackageName and VersionName in api/openapi.yaml.
const (
	maxName    = 1024
	maxVersion = 256
)

// requiredText reads a parameter that the operation needs.
func requiredText(q service.Query, name string, maxLen int) (string, error) {
	v, err := q.Text(name, maxLen, nil)
	if err == nil && v == "" {
		err = service.Invalid(name, "required")
	}
	return v, err
}

// decide decides the versions of pkg on the mirror; a failed read is internal.
func (o *Ops) decide(ctx context.Context, mirror string, pkg stored, versions []version) ([]policy.Decision,
	error) {
	names := make([]string, len(versions))
	for i, v := range versions {
		names[i] = v.name
	}
	out, err := o.api.DecideAll(ctx, mirror, pkg.norm, pkg.name, names)
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return nil, o.api.ReadFailed("the decisions of the versions", err)
	}
	return out, err
}

// stored is what the node holds of one package: its name as the store holds it, its normal form, and its
// versions, one per exact key.
type stored struct {
	name, norm string
	lastSeen   time.Time
	versions   []version
	// rows are the publish times and the hash records of the package.
	rows []store.SeenVersion
}

// version is one version of a package: the name as the store first holds it, its exact key, and its publish time.
type version struct {
	name, key string
	published time.Time
}

// read reads what the node holds of the package that the client named raw. The store keeps a name as the adapter
// writes it, so both the name as sent and its normal form are read, as a decision reads them. A name that the
// rules of the package type cannot read has no record.
func (o *Ops) read(ctx context.Context, typ string, r entries.Rules, raw string) (stored, error) {
	if r.Normalize == nil {
		return stored{name: raw}, nil
	}
	norm, err := r.Normalize(raw)
	if err != nil {
		return stored{name: raw}, nil
	}
	names := []string{norm}
	if raw != norm {
		names = append(names, raw)
	}
	st := o.api.Store()
	rows, err := st.SeenVersions(ctx, typ, names...)
	if err != nil {
		return stored{}, o.api.ReadFailed("the versions", err)
	}
	pkg := stored{name: raw, norm: norm, rows: rows}
	var sights []store.VersionSight
	for _, n := range names {
		s, err := st.VersionSights(ctx, typ, n)
		if err != nil {
			return stored{}, o.api.ReadFailed("the versions", err)
		}
		sights = append(sights, s...)
	}
	pkgs, err := st.Packages(ctx, typ, names...)
	if err != nil {
		return stored{}, o.api.ReadFailed("the packages", err)
	}
	for _, p := range pkgs {
		if p.LastSeen.After(pkg.lastSeen) {
			pkg.lastSeen, pkg.name = p.LastSeen, p.Name
		}
	}
	pkg.versions = group(rows, sights, r.ExactKey)
	return pkg, nil
}

// group returns one version per exact key of rows and sights, in natural order. The publish time of a version is
// the time of the whole version, or else the latest time of one of its files, as a decision reads it.
func group(rows []store.SeenVersion, sights []store.VersionSight, exactKey policy.VersionKey) []version {
	at := map[string]int{}
	var out []version
	var whole []bool
	add := func(name string) int {
		k, err := exactKey(name)
		if err != nil {
			return -1
		}
		if i, ok := at[k]; ok {
			return i
		}
		at[k] = len(out)
		out = append(out, version{name: name, key: k})
		whole = append(whole, false)
		return len(out) - 1
	}
	for _, r := range rows {
		i := add(r.Version)
		switch {
		case i < 0 || r.Published.IsZero() || whole[i]:
		case r.File == "":
			out[i].published, whole[i] = r.Published, true
		case r.Published.After(out[i].published):
			out[i].published = r.Published
		}
	}
	for _, s := range sights {
		add(s.Version)
	}
	sortNatural(out)
	return out
}
