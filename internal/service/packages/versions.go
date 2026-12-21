// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package packages

import (
	"context"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/exemptions"
	"github.com/tobias-nawa/mirror/internal/store"
)

// DecisionView is a decision as the API shows it (Decision of api/openapi.yaml).
type DecisionView struct {
	Serve      bool
	Code       string
	Message    string
	Until      time.Time
	DryRunCode string
	DecidedAt  time.Time
}

// VersionView is a version as a list shows it (VersionSummary of api/openapi.yaml).
type VersionView struct {
	Version   string
	Published time.Time
	Decision  DecisionView
}

func (o *Ops) decisionView(typ, pkg string, v version, d policy.Decision, now time.Time) DecisionView {
	return DecisionView{Serve: d.Action == policy.ActionServe, Code: string(d.Code), Until: d.Until,
		DryRunCode: string(d.WouldBlock), DecidedAt: now,
		Message: service.DecisionMessage(typ, pkg, v.name, v.published, d, now)}
}

// ListVersions returns one page of the versions of one package of the mirror with their decisions (listVersions).
// The decisions are made for the versions of the page, or for every version with the filter result.
func (o *Ops) ListVersions(ctx context.Context, who service.APICaller, mirror string, q service.Query) (
	service.Page[VersionView], error) {
	mc, r, err := o.mirrorOf(who, mirror)
	if err != nil {
		return service.Page[VersionView]{}, err
	}
	lq, err := parseVersionList(q, mirror)
	if err != nil {
		return service.Page[VersionView]{}, err
	}
	pkg, err := o.read(ctx, mc.Type, r, lq.name)
	if err != nil {
		return service.Page[VersionView]{}, err
	}
	if len(pkg.versions) == 0 {
		return service.Page[VersionView]{}, errNoPackage
	}
	now := o.api.Now()
	kept, err := o.filter(ctx, mirror, pkg, lq.result, now)
	if err != nil {
		return service.Page[VersionView]{}, err
	}
	field, desc := service.SortOf(lq.sort)
	all := make([]service.Sorted[*VersionView], 0, len(kept))
	for i, v := range kept {
		key := service.SortKey("", v.view.Published)
		if field == "version" {
			key = service.SortKey(naturalKey(v.v.key), time.Time{})
		}
		all = append(all, service.Sorted[*VersionView]{Key: key, ID: nameID(v.v.key), Item: &kept[i].view})
	}
	got, err := service.PageOf(o.api, all, desc, lq.page)
	if err != nil {
		return service.Page[VersionView]{}, err
	}
	items, err := o.decidePage(ctx, mirror, mc.Type, pkg, got.Items, now)
	if err != nil {
		return service.Page[VersionView]{}, err
	}
	return service.Page[VersionView]{Next: got.Next, Items: items}, nil
}

// versionList is the query of listVersions.
type versionList struct {
	name, result, sort string
	page               service.PageRequest
}

// parseVersionList reads the query of listVersions; the cursor is bound to the mirror and the query.
func parseVersionList(q service.Query, mirror string) (versionList, error) {
	var l versionList
	var err error
	if l.name, err = requiredText(q, "package", maxName); err != nil {
		return l, err
	}
	if l.result, err = q.Enum("result", "", "serve", "block"); err != nil {
		return l, err
	}
	if l.sort, err = q.Enum("sort", "-published", "published", "-published", "version", "-version"); err != nil {
		return l, err
	}
	l.page, err = q.Page(service.MaxPageSize, strings.Join([]string{"versions", mirror, l.name, l.result, l.sort},
		"|"))
	return l, err
}

// decidePage decides the versions of a page that the filter did not decide already, and returns the views.
func (o *Ops) decidePage(ctx context.Context, mirror, typ string, pkg stored, page []*VersionView, now time.Time) (
	[]VersionView, error) {
	out := make([]VersionView, 0, len(page))
	var undecided []version
	for _, v := range page {
		if v.Decision.Code == "" {
			undecided = append(undecided, version{name: v.Version, published: v.Published})
		}
	}
	decisions, err := o.decide(ctx, mirror, pkg, undecided)
	if err != nil {
		return nil, err
	}
	n := 0
	for _, v := range page {
		if v.Decision.Code == "" {
			v.Decision = o.decisionView(typ, pkg.name, undecided[n], decisions[n], now)
			n++
		}
		out = append(out, *v)
	}
	return out, nil
}

// listed is a version of a list with its view.
type listed struct {
	v    version
	view VersionView
}

// filter returns the versions that the filter result keeps, with their decisions; without a filter, every version
// and no decision.
func (o *Ops) filter(ctx context.Context, mirror string, pkg stored, result string, now time.Time) ([]listed,
	error) {
	out := make([]listed, 0, len(pkg.versions))
	if result == "" {
		for _, v := range pkg.versions {
			out = append(out, listed{v: v, view: VersionView{Version: v.name, Published: v.published}})
		}
		return out, nil
	}
	decisions, err := o.decide(ctx, mirror, pkg, pkg.versions)
	if err != nil {
		return nil, err
	}
	typ := o.api.Settings().Mirrors[mirror].Type
	for i, v := range pkg.versions {
		d := o.decisionView(typ, pkg.name, v, decisions[i], now)
		if d.Serve == (result == "serve") {
			out = append(out, listed{v: v, view: VersionView{Version: v.name, Published: v.published, Decision: d}})
		}
	}
	return out, nil
}

// FileView is a file of a version as the API shows it (File of api/openapi.yaml).
type FileView struct {
	Path        string
	Size        int64
	HasSize     bool
	Published   time.Time
	Hashes      []HashView
	HashRecord  string
	Cached      bool
	Quarantined bool
}

// HashView is a hash of a file.
type HashView struct{ Algorithm, Value string }

// VersionDetail is one version with its files (Version of api/openapi.yaml).
type VersionDetail struct {
	Mirror, Type, Package, Version string
	Published                      time.Time
	Decision                       DecisionView
	Files                          []FileView
	FilesTruncated                 bool
	Feed                           FeedView
	// ExemptionID is the exemption in force for the version, with its expiry; empty without one.
	ExemptionID      string
	ExemptionExpires time.Time
}

// FeedView is what the feed says about a version (FeedResult of api/openapi.yaml).
type FeedView struct {
	Listed  bool
	Entries []string
	ReadAt  time.Time
}

// maxFiles is the maxItems of Version.files, and maxFeedEntries of FeedResult.entries.
const (
	maxFiles       = 1000
	maxFeedEntries = 100
)

var errNoVersion = service.NewProblem(service.ProblemNotFound, "mirror holds no record of this version on this "+
	"mirror; a client that asks for it starts a fetch")

// GetVersion returns one version of a package of the mirror with its files, its decision, the answer of the feed,
// and the exemption in force (getVersion).
func (o *Ops) GetVersion(ctx context.Context, who service.APICaller, mirror string, q service.Query) (
	VersionDetail, error) {
	mc, r, err := o.mirrorOf(who, mirror)
	if err != nil {
		return VersionDetail{}, err
	}
	name, err := requiredText(q, "package", maxName)
	if err != nil {
		return VersionDetail{}, err
	}
	raw, err := requiredText(q, "version", maxVersion)
	if err != nil {
		return VersionDetail{}, err
	}
	pkg, err := o.read(ctx, mc.Type, r, name)
	if err != nil {
		return VersionDetail{}, err
	}
	v, ok := find(pkg, raw, r.ExactKey)
	if !ok {
		return VersionDetail{}, errNoVersion
	}
	decisions, err := o.decide(ctx, mirror, pkg, []version{v})
	if err != nil {
		return VersionDetail{}, err
	}
	now := o.api.Now()
	out := VersionDetail{Mirror: mirror, Type: mc.Type, Package: pkg.name, Version: v.name, Published: v.published,
		Decision: o.decisionView(mc.Type, pkg.name, v, decisions[0], now)}
	if out.Files, out.FilesTruncated, err = o.files(ctx, mirror, pkg, v, r.ExactKey); err != nil {
		return VersionDetail{}, err
	}
	if out.Feed, err = o.feed(ctx, mirror, pkg.norm, v.name); err != nil {
		return VersionDetail{}, err
	}
	rows, err := o.api.Store().Exemptions(ctx, mirror)
	if err != nil {
		return VersionDetail{}, o.api.ReadFailed("the exemptions", err)
	}
	out.ExemptionID, out.ExemptionExpires, _ = exemptions.InForce(o.api.Settings(), rows, mirror, pkg.norm, v.name,
		now)
	return out, nil
}

// files returns the files of version v: those with a hash record, and those with a publish time of their own.
func (o *Ops) files(ctx context.Context, mirror string, pkg stored, v version, exactKey policy.VersionKey) (
	[]FileView, bool, error) {
	recs, err := o.hashRecords(ctx, o.api.Settings().Mirrors[mirror].Type, pkg)
	if err != nil {
		return nil, false, err
	}
	fs := fileSet{byPath: map[string]*FileView{}}
	for _, r := range recs {
		if k, err := exactKey(r.Version); err != nil || k != v.key {
			continue
		}
		f := fs.file(r.File)
		f.Size, f.HasSize, f.HashRecord = r.Size, true, hex.EncodeToString(r.SHA256[:])
		if r.TypeHashAlg != "" {
			f.Hashes = []HashView{{Algorithm: r.TypeHashAlg, Value: r.TypeHash}}
		}
	}
	for _, r := range pkg.rows {
		if k, err := exactKey(r.Version); err == nil && k == v.key && r.File != "" && !r.Published.IsZero() {
			fs.file(r.File).Published = r.Published
		}
	}
	return o.withStates(ctx, mirror, fs)
}

// hashRecords returns the hash records of the package under its normal name and under the name the client gave.
func (o *Ops) hashRecords(ctx context.Context, typ string, pkg stored) ([]store.HashRecord, error) {
	var recs []store.HashRecord
	for _, n := range distinct(pkg.norm, pkg.name) {
		got, err := o.api.Store().PackageHashRecords(ctx, typ, n)
		if err != nil {
			return nil, o.api.ReadFailed("the files", err)
		}
		recs = append(recs, got...)
	}
	return recs, nil
}

// fileSet collects the files of a version by path.
type fileSet struct {
	byPath map[string]*FileView
	paths  []string
}

// file returns the file at path, a new one the first time.
func (s *fileSet) file(path string) *FileView {
	if f, ok := s.byPath[path]; ok {
		return f
	}
	s.byPath[path] = &FileView{Path: path, Hashes: []HashView{}}
	s.paths = append(s.paths, path)
	return s.byPath[path]
}

// withStates returns the first maxFiles files of fs by path with their state on this node, and whether more exist.
func (o *Ops) withStates(ctx context.Context, mirror string, fs fileSet) ([]FileView, bool, error) {
	paths := fs.paths
	slices.Sort(paths)
	truncated := len(paths) > maxFiles
	paths = paths[:min(len(paths), maxFiles)]
	var sums []string
	for _, p := range paths {
		if s := fs.byPath[p].HashRecord; s != "" {
			sums = append(sums, s)
		}
	}
	states, err := o.api.Store().FileStates(ctx, mirror, sums)
	if err != nil {
		return nil, false, o.api.ReadFailed("the files", err)
	}
	out := make([]FileView, 0, len(paths))
	for _, p := range paths {
		f := fs.byPath[p]
		f.Cached, f.Quarantined = states[f.HashRecord].Cached, states[f.HashRecord].Quarantined
		out = append(out, *f)
	}
	return out, truncated, nil
}

// distinct returns a, and b when it differs.
func distinct(a, b string) []string {
	if a == b || b == "" {
		return []string{a}
	}
	return []string{a, b}
}

// feed returns what the feed says about the version. A feed that cannot be read is not listed and never read: the
// decision says feed-unavailable.
func (o *Ops) feed(ctx context.Context, mirror, pkg, version string) (FeedView, error) {
	f, reports, err := o.api.FeedReports(ctx, mirror, pkg, version)
	if err != nil {
		return FeedView{}, nil
	}
	out := FeedView{Listed: f.Status == policy.FeedListed, ReadAt: f.ReadAt}
	out.Entries = reports[:min(len(reports), maxFeedEntries)]
	return out, nil
}

// VersionRef is one version that checkVersions asks for.
type VersionRef struct{ Package, Version string }

// VersionCheck is the answer for one version (VersionCheck of api/openapi.yaml). Found is false for a version the
// node holds no record of, which then has no decision.
type VersionCheck struct {
	Package, Version string
	Found            bool
	Published        time.Time
	Decision         DecisionView
}

// maxChecks is the maxItems of VersionCheckRequest.items, and checksPerRequest the versions that count as one
// request (docs/concepts/08-api.md, "Limits").
const (
	maxChecks        = 500
	checksPerRequest = 100
)

// CheckVersions decides many versions of the mirror at once, such as those of a lock file (checkVersions). It
// counts as one request per 100 versions, and writes nothing. body decodes the request after the check of the
// scope.
func (o *Ops) CheckVersions(ctx context.Context, who service.APICaller, mirror string,
	body func(*[]VersionRef) error) ([]VersionCheck, error) {
	mc, r, err := o.mirrorOf(who, mirror)
	if err != nil {
		return nil, err
	}
	var items []VersionRef
	if err := body(&items); err != nil {
		return nil, err
	}
	if err := checkItems(items); err != nil {
		return nil, err
	}
	if err := o.api.Charge(who, (len(items)+checksPerRequest-1)/checksPerRequest-1); err != nil {
		return nil, err
	}
	now := o.api.Now()
	out := make([]VersionCheck, len(items))
	// One read and one decision per package, for every version of it that the call names.
	type wanted struct {
		pkg stored
		at  []int
		vs  []version
	}
	var order []string
	byName := map[string]*wanted{}
	for i, it := range items {
		out[i] = VersionCheck{Package: it.Package, Version: it.Version}
		w := byName[it.Package]
		if w == nil {
			pkg, err := o.read(ctx, mc.Type, r, it.Package)
			if err != nil {
				return nil, err
			}
			w = &wanted{pkg: pkg}
			byName[it.Package] = w
			order = append(order, it.Package)
		}
		if v, ok := find(w.pkg, it.Version, r.ExactKey); ok {
			w.at, w.vs = append(w.at, i), append(w.vs, v)
		}
	}
	for _, name := range order {
		w := byName[name]
		d, err := o.decide(ctx, mirror, w.pkg, w.vs)
		if err != nil {
			return nil, err
		}
		for k, i := range w.at {
			out[i].Found, out[i].Published = true, w.vs[k].published
			out[i].Decision = o.decisionView(mc.Type, w.pkg.name, w.vs[k], d[k], now)
		}
	}
	return out, nil
}

// find returns the version of pkg whose exact key is the key of raw.
func find(pkg stored, raw string, exactKey policy.VersionKey) (version, bool) {
	k, err := exactKey(raw)
	if err != nil {
		return version{}, false
	}
	i := slices.IndexFunc(pkg.versions, func(v version) bool { return v.key == k })
	if i < 0 {
		return version{}, false
	}
	return pkg.versions[i], true
}

// checkItems checks the versions of checkVersions: 1 to 500, each with a package and a version within the bounds
// of the schema.
func checkItems(items []VersionRef) error {
	if len(items) == 0 || len(items) > maxChecks {
		return service.Invalid("/items", "1 to "+strconv.Itoa(maxChecks)+" versions; send more in another call")
	}
	for i, it := range items {
		at := "/items/" + strconv.Itoa(i)
		switch {
		case it.Package == "" || len(it.Package) > maxName:
			return service.Invalid(at+"/package", "1 to "+strconv.Itoa(maxName)+" bytes")
		case it.Version == "" || len(it.Version) > maxVersion:
			return service.Invalid(at+"/version", "1 to "+strconv.Itoa(maxVersion)+" bytes")
		}
	}
	return nil
}
