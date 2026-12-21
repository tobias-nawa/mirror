// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package settings

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The private namespaces (docs/concepts/04-policy-model.md, check 1): a name in a private namespace of its package
// type is never asked of an upstream, except by the one mirror whose serve_private_namespaces names the namespace.
// A namespace of the database adds to those of the file; the settings in force hold both, so a change goes through
// the reload path, and the policy of every mirror of the type is built again.

// NamespaceParams are the query parameters of listPrivateNamespaces.
var NamespaceParams = []string{"type", "source", "limit", "cursor"}

// NamespacePath is the path of the private namespace id, for Location and for existing.
func NamespacePath(id string) string { return "/api/v1/private-namespaces/" + id }

// packageTypes are the package types of PackageType in api/openapi.yaml.
var packageTypes = []string{"go", "pypi", "npm", "oci", "cargo", "maven", "nuget", "rpm", "apt", "apk", "pacman"}

// maxNamespace is the maxLength of PrivateNamespaceCreate.namespace in api/openapi.yaml.
const maxNamespace = 300

// Namespace is a private namespace as the admin API shows it (PrivateNamespace of api/openapi.yaml).
type Namespace struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Namespace string `json:"namespace"`
	// ServedBy is the mirror whose serve_private_namespaces names the namespace, or "".
	ServedBy string `json:"served_by,omitempty"`
	Source   string `json:"source"`
	ETag     string `json:"-"`
}

// seal sets the ETag from the answer of getPrivateNamespace without its etag.
func (n *Namespace) seal() {
	// A struct of strings always marshals.
	b, _ := json.Marshal(n)
	sum := sha256.Sum256(b)
	n.ETag = `"` + hex.EncodeToString(sum[:16]) + `"`
}

// servedBy returns the mirror of s of the package type typ whose serve_private_namespaces names ns.
func servedBy(s *config.Settings, typ, ns string) string {
	for name, mc := range s.Mirrors {
		if mc != nil && mc.Type == typ && slices.Contains(mc.Policy.ServePrivateNamespaces, ns) {
			return name
		}
	}
	return ""
}

func dbNamespace(row store.Namespace, s *config.Settings) Namespace {
	n := Namespace{ID: strconv.FormatInt(row.ID, 10), Type: row.Type, Namespace: row.Namespace,
		ServedBy: servedBy(s, row.Type, row.Namespace), Source: SourceDatabase}
	n.seal()
	return n
}

// fileNamespaces returns the private namespaces of the config file. The id of each is "f" and the first 32 hex
// digits of the sha256 of its type and namespace, so it is the same on every read and every node.
func fileNamespaces(s *config.Settings) []Namespace {
	var out []Namespace
	for _, typ := range packageTypes {
		for _, ns := range s.FileNamespaces(typ) {
			sum := sha256.Sum256([]byte("namespace\x00" + typ + "\x00" + ns))
			n := Namespace{ID: "f" + hex.EncodeToString(sum[:16]), Type: typ, Namespace: ns,
				ServedBy: servedBy(s, typ, ns), Source: SourceFile}
			n.seal()
			out = append(out, n)
		}
	}
	return out
}

var errNoNamespace = service.NewProblem(service.ProblemNotFound, "no private namespace has this id; list them "+
	"for their ids")

// parseID reads the id of a namespace: the number of one of the database, or the id of one of the file, which
// starts with "f".
func parseID(raw string) (id int64, file bool, err error) {
	if !service.IDPattern.MatchString(raw) {
		return 0, false, service.Invalid("id", "an id is 1 to 64 characters A to Z, a to z, 0 to 9, _, and -")
	}
	if strings.HasPrefix(raw, "f") {
		return 0, true, nil
	}
	id, perr := strconv.ParseInt(raw, 10, 64)
	if perr != nil || id < 1 {
		return 0, false, errNoNamespace
	}
	return id, false, nil
}

// findNamespace returns the namespace rawID, from the config file or the database.
func (o *Ops) findNamespace(ctx context.Context, rawID string) (Namespace, error) {
	id, file, err := parseID(rawID)
	if err != nil {
		return Namespace{}, err
	}
	s := o.api.Settings()
	if file {
		for _, n := range fileNamespaces(s) {
			if n.ID == rawID {
				return n, nil
			}
		}
		return Namespace{}, errNoNamespace
	}
	row, err := o.api.Store().Namespace(ctx, id)
	if err != nil {
		return Namespace{}, o.api.ReadFailed("the private namespace", err)
	}
	return dbNamespace(row, s), nil
}

// GetNamespace returns one private namespace (getPrivateNamespace).
func (o *Ops) GetNamespace(ctx context.Context, who service.APICaller, rawID string) (Namespace, error) {
	if err := o.api.Require(who, scopeRead, scopePolicy); err != nil {
		return Namespace{}, err
	}
	return o.findNamespace(ctx, rawID)
}

// ListNamespaces returns one page of the private namespaces of the file and the database (listPrivateNamespaces),
// sorted by type and namespace.
func (o *Ops) ListNamespaces(ctx context.Context, who service.APICaller, q service.Query) (
	service.Page[Namespace], error) {
	if err := o.api.Require(who, scopeRead, scopePolicy); err != nil {
		return service.Page[Namespace]{}, err
	}
	typ, err := q.Enum("type", "", packageTypes...)
	if err != nil {
		return service.Page[Namespace]{}, err
	}
	source, err := q.Enum("source", "", SourceFile, SourceDatabase)
	if err != nil {
		return service.Page[Namespace]{}, err
	}
	page, err := q.Page(service.MaxPageSize, strings.Join([]string{"namespaces", typ, source}, "|"))
	if err != nil {
		return service.Page[Namespace]{}, err
	}
	rows, err := o.api.Store().Namespaces(ctx)
	if err != nil {
		return service.Page[Namespace]{}, o.api.ReadFailed("the private namespaces", err)
	}
	s := o.api.Settings()
	all := fileNamespaces(s)
	for _, r := range rows {
		all = append(all, dbNamespace(r, s))
	}
	var items []service.Sorted[Namespace]
	for _, n := range all {
		if service.Keep(typ, n.Type) && service.Keep(source, n.Source) {
			items = append(items, service.Sorted[Namespace]{Key: service.SortKey(n.Type+"\x00"+n.Namespace,
				time.Time{}), ID: n.ID, Item: n})
		}
	}
	return service.PageOf(o.api, items, false, page)
}

// NamespaceRequest is the body of createPrivateNamespace as the client sent it; CreateNamespace checks it.
type NamespaceRequest struct {
	Type, Namespace string
}

// checkNamespace checks the body of a create. The rules of the config reference check the namespace again with
// the whole new settings.
func checkNamespace(req NamespaceRequest) error {
	switch {
	case !slices.Contains(packageTypes, req.Type):
		return service.Invalid("/type", "use one of "+strings.Join(packageTypes, ", "))
	case req.Namespace == "" || len(req.Namespace) > maxNamespace:
		return service.Invalid("/namespace", "a namespace has 1 to "+strconv.Itoa(maxNamespace)+" bytes")
	case strings.ContainsAny(req.Namespace, " \t") || strings.Contains(strings.TrimSuffix(req.Namespace, "*"), "*"):
		return service.Invalid("/namespace", `an exact name, or a prefix that ends in *, such as "@example-corp/*", `+
			"without spaces")
	}
	// The audit log takes a namespace by the rules of a package name.
	if err := audit.CheckField("package", req.Namespace); err != nil {
		return service.Invalid("/namespace", err.Error())
	}
	return nil
}

// CreateNamespace adds a private namespace (createPrivateNamespace). body decodes the request after the check of
// the scope. A namespace that the file or the database declares already is not added twice.
func (o *Ops) CreateNamespace(ctx context.Context, who service.APICaller, body func(*NamespaceRequest) error) (
	Namespace, error) {
	if err := o.api.Require(who, scopePolicy); err != nil {
		return Namespace{}, err
	}
	var req NamespaceRequest
	if err := body(&req); err != nil {
		return Namespace{}, err
	}
	if err := checkNamespace(req); err != nil {
		return Namespace{}, err
	}
	s := o.api.Settings()
	if s.Database.IgnoreSettings {
		return Namespace{}, errIgnored
	}
	if slices.Contains(s.FileNamespaces(req.Type), req.Namespace) {
		return Namespace{}, service.NewProblem(service.ProblemSetInFile, "the config file declares this "+
			"namespace already, and the entry of the file counts; change the file and reload it")
	}
	stored := func(ctx context.Context) (config.Stored, error) {
		st, err := o.storedState(ctx)
		if err != nil {
			return st, err
		}
		st.Namespaces[req.Type] = append(st.Namespaces[req.Type], req.Namespace)
		return st, nil
	}
	var out store.Namespace
	write := func(_, next *config.Settings) error {
		return o.api.Change(ctx, func(tx *store.Agreed) error {
			if err := o.admitNamespace(ctx, tx, req); err != nil {
				return err
			}
			var err error
			out, err = tx.AddNamespace(ctx, store.Namespace{Type: req.Type, Namespace: req.Namespace,
				CreatedBy: audit.Token(who.TokenID()).String(), CreatedAt: o.api.Now()})
			if err != nil {
				return err
			}
			return o.logNamespace(ctx, tx, who, audit.NamespaceAdd, out)
		})
	}
	if err := o.api.Apply(ctx, stored, write); err != nil {
		return Namespace{}, err
	}
	return dbNamespace(out, o.api.Settings()), nil
}

// admitNamespace refuses, in the transaction of a create, a namespace that the database holds already and a type
// whose list is full.
func (o *Ops) admitNamespace(ctx context.Context, tx *store.Agreed, req NamespaceRequest) error {
	rows, err := tx.Namespaces(ctx)
	if err != nil {
		return err
	}
	n := 0
	for _, r := range rows {
		if r.Type != req.Type {
			continue
		}
		n++
		if r.Namespace == req.Namespace {
			return &service.Problem{Code: service.ProblemAlreadyExists,
				Existing: NamespacePath(strconv.FormatInt(r.ID, 10)),
				Detail:   "this private namespace exists already; read it at the path in existing"}
		}
	}
	if n >= o.api.MaxEntries() {
		return service.NewProblem(service.ProblemTooManyEntries, "the package type holds "+
			strconv.Itoa(o.api.MaxEntries())+" private namespaces; remove one first, or name a prefix")
	}
	return nil
}

// DeleteNamespace removes a private namespace of the database (deletePrivateNamespace). values are the If-Match
// headers. A namespace that a mirror serves gets wrong-state: remove it from serve_private_namespaces first.
func (o *Ops) DeleteNamespace(ctx context.Context, who service.APICaller, rawID string, values []string) error {
	if err := o.api.Require(who, scopePolicy); err != nil {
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
		if _, err := o.findNamespace(ctx, rawID); err != nil {
			return err
		}
		return service.NewProblem(service.ProblemSetInFile, "the namespace is in the config file, so it is read "+
			"only; remove it from the file and reload it")
	}
	if o.api.Settings().Database.IgnoreSettings {
		return errIgnored
	}
	stored := func(ctx context.Context) (config.Stored, error) {
		row, err := o.api.Store().Namespace(ctx, id)
		if err != nil {
			return config.Stored{}, o.api.ReadFailed("the private namespace", err)
		}
		if mirror := servedBy(o.api.Settings(), row.Type, row.Namespace); mirror != "" {
			return config.Stored{}, service.NewProblem(service.ProblemWrongState, "mirror "+mirror+" names the "+
				"namespace in serve_private_namespaces; remove it there first")
		}
		st, err := o.storedState(ctx)
		if err != nil {
			return st, err
		}
		list := st.Namespaces[row.Type]
		if i := slices.Index(list, row.Namespace); i >= 0 {
			st.Namespaces[row.Type] = slices.Delete(list, i, i+1)
		}
		return st, nil
	}
	write := func(old, _ *config.Settings) error {
		return o.api.Change(ctx, func(tx *store.Agreed) error {
			row, err := tx.Namespace(ctx, id)
			if err != nil {
				return o.api.ReadFailed("the private namespace", err)
			}
			if dbNamespace(row, old).ETag != tag {
				return service.NewProblem(service.ProblemPreconditionFailed, "the namespace changed since it was "+
					"read; read it again and decide again")
			}
			if err := tx.RemoveNamespace(ctx, id); err != nil {
				return err
			}
			return o.logNamespace(ctx, tx, who, audit.NamespaceRemove, row)
		})
	}
	return o.api.Apply(ctx, stored, write)
}

// logNamespace appends the audit log entry of a change of the namespace n.
func (o *Ops) logNamespace(ctx context.Context, tx *store.Agreed, who service.APICaller, kind audit.Kind,
	n store.Namespace) error {
	return o.api.AppendAudit(ctx, tx, who, audit.Event{Kind: kind, Notes: []audit.Note{
		{Name: "type", Value: n.Type}, {Name: "namespace", Value: n.Namespace},
		{Name: "id", Value: strconv.FormatInt(n.ID, 10)}}})
}
