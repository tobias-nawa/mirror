// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// CreateRequest is the body of createMirror as the client sent it: the name, every other member by its path below
// mirrors.<name>., such as upstream or policy.cooldown, and upstream_secret, which is never stored.
type CreateRequest struct {
	Name   string
	Keys   Keys
	Secret *string
}

var errIgnored = service.NewProblem(service.ProblemSettingsIgnored, "database.ignore_settings is true, so the "+
	"mirrors of the database are not used and cannot change; change the config file and reload it")

var errInFile = service.NewProblem(service.ProblemSetInFile, "the mirror is defined in the config file, so it is "+
	"read only; change it in the file and reload it")

// exists is the answer to a name that a mirror has already.
func exists(name string) error {
	return &service.Problem{Code: service.ProblemAlreadyExists, Existing: ConfigPath(name),
		Detail: "a mirror of this name exists already; read it at the path in existing, or choose another name"}
}

// Create adds a mirror to the database (createMirror): its keys pass the checks of the config file, its upstream
// answers the test request, and it is in force from the next request. The policy table needs policy.write and the
// cache table cache.write besides mirrors.write. body decodes the request after the check of the scope.
func (o *Ops) Create(ctx context.Context, who service.APICaller, body func(*CreateRequest) error) (ConfigView,
	error) {
	if err := o.api.Require(who, scopeWrite); err != nil {
		return ConfigView{}, err
	}
	var req CreateRequest
	if err := body(&req); err != nil {
		return ConfigView{}, err
	}
	if err := o.checkCreate(who, req); err != nil {
		return ConfigView{}, err
	}
	name, k := req.Name, req.Keys
	m, err := checked(o.api.Settings(), name, k)
	if err != nil {
		return ConfigView{}, err
	}
	if err := o.api.CheckNewMirrorType(ctx, name, m.Type); err != nil {
		return ConfigView{}, err
	}
	if err := o.api.CheckMirrorUpstream(ctx, name, m); err != nil {
		return ConfigView{}, err
	}
	var out ConfigView
	var notes []audit.Note
	err = o.api.ChangeMirrors(ctx, func(cur *config.Settings) (*config.Settings, error) {
		switch {
		case cur.Database.IgnoreSettings:
			return nil, errIgnored
		case cur.Mirrors[name] != nil:
			return nil, exists(name)
		}
		m, err := checked(cur, name, k)
		if err != nil {
			return nil, err
		}
		next := withMirrors(cur)
		next.Mirrors[name] = m
		out = configView(next, name, m)
		notes = takesDefaultPaths(cur, name, m)
		return next, nil
	}, func() error {
		return o.api.Change(ctx, func(tx *store.Agreed) error {
			return o.store(ctx, tx, who, change{kind: audit.MirrorAdd, name: name, next: k, notes: notes})
		})
	})
	if err == nil && len(notes) > 0 {
		o.api.Logger().Warn("a new OCI mirror takes over from the default mirror the paths below /v2/ that start "+
			"with its name", "mirror", name)
	}
	return out, err
}

// takesDefaultPaths returns the note of a new OCI mirror name while types.oci.default_mirror is set: a path below
// /v2/ whose first segment is name went to the default mirror as a repository, such as /v2/library/alpine/..., and
// goes to the new mirror from now on, since a mirror name wins (decision 0079). The audit log entry names the
// default mirror whose paths it takes.
func takesDefaultPaths(cur *config.Settings, name string, m *config.Mirror) []audit.Note {
	ts := cur.Types["oci"]
	if m.Type != "oci" || ts == nil || ts.DefaultMirror == "" || ts.DefaultMirror == name {
		return nil
	}
	return []audit.Note{{Name: "takes_paths_of_default_mirror", Value: ts.DefaultMirror}}
}

// checkCreate checks a request of createMirror before anything else is read: the secret, the scopes of the tables,
// the name, the texts, and whether the name is free.
func (o *Ops) checkCreate(who service.APICaller, req CreateRequest) error {
	if err := checkSecret(req.Secret); err != nil {
		return err
	}
	if err := o.tableScopes(who, req.Keys); err != nil {
		return err
	}
	if !validName(req.Name) {
		return service.Invalid("/name", "a mirror name has 1 to 63 characters a to z, 0 to 9, and -, not at the "+
			"start or end")
	}
	if config.IsOCIPathWord(req.Name) {
		return service.Invalid("/name", "the name is a word of the OCI routes below /v2/; choose another name")
	}
	if err := checkTexts(req.Keys); err != nil {
		return err
	}
	s := o.api.Settings()
	if s.Database.IgnoreSettings {
		return errIgnored
	}
	if s.Mirrors[req.Name] != nil {
		return exists(req.Name)
	}
	return nil
}

// tableScopes requires policy.write for a key of the policy table and cache.write for one of the cache table
// (docs/concepts/05-roles-and-auth.md: a change of the policy needs policy.write).
func (o *Ops) tableScopes(who service.APICaller, k Keys) error {
	if len(k.table("policy")) > 0 {
		if err := o.api.Require(who, scopePolicy); err != nil {
			return err
		}
	}
	if len(k.table("cache")) > 0 {
		return o.api.Require(who, scopeCache)
	}
	return nil
}

// checkTexts checks every text of k by the rules of the audit log, which writes each of them: a reason or an owner
// as one, any other text with the limit of a reason. The CA is written as its hash.
func checkTexts(k Keys) error {
	for _, key := range k.sorted() {
		field := "reason"
		if strings.HasSuffix(key, "_owner") {
			field = "owner"
		}
		values, _ := k[key].([]string)
		if s, ok := k[key].(string); ok && key != "upstream_ca_pem" {
			values = []string{s}
		}
		for _, v := range values {
			if err := audit.CheckField(field, v); err != nil {
				return service.Invalid("/"+strings.ReplaceAll(key, ".", "/"), err.Error())
			}
		}
	}
	return nil
}

// checked checks the keys k of the mirror name below the levels of cur: the CA, the rules of the config file, and
// the policy as the core merges it, so a mirror that would not be served is refused.
func checked(cur *config.Settings, name string, k Keys) (*config.Mirror, error) {
	if err := checkCA(k); err != nil {
		return nil, err
	}
	m, err := load(cur, name, k)
	if err != nil {
		return nil, err
	}
	if err := servedOnce(cur, name, m); err != nil {
		return nil, err
	}
	probe := withMirrors(cur)
	probe.Mirrors = map[string]*config.Mirror{name: m}
	if err := service.CheckPolicies(probe); err != nil {
		return nil, service.Invalid("/type", "the core cannot serve a mirror of this package type with this "+
			"policy; use go, npm, pypi, cargo, maven, or nuget, and check the policy table")
	}
	return m, nil
}

// change is a change of the keys of the mirror name from old to next, with the kind of its audit log entry and the
// notes of the entry, such as what a removal took with the mirror.
type change struct {
	kind      audit.Kind
	name      string
	old, next Keys
	notes     []audit.Note
}

// servedOnce refuses a private namespace that another mirror of cur of the same package type serves, from the file
// or the database: one mirror serves a namespace, so its packages never come from another upstream (decision 0029).
func servedOnce(cur *config.Settings, name string, m *config.Mirror) error {
	for _, other := range slices.Sorted(maps.Keys(cur.Mirrors)) {
		o := cur.Mirrors[other]
		if other == name || o.Type != m.Type {
			continue
		}
		for _, ns := range m.Policy.ServePrivateNamespaces {
			if slices.Contains(o.Policy.ServePrivateNamespaces, ns) {
				return service.Invalid("/policy/serve_private_namespaces", "names a namespace that the mirror "+
					other+" serves too. One mirror serves a namespace; remove the entry from one of them")
			}
		}
	}
	return nil
}

// store writes the keys next of the mirror name in place of old, with the audit log entry of kind: mirror.add
// without old, mirror.remove without next, and mirror.change with both. The keys the database holds must be old: a
// change of another caller since the read gets precondition-failed.
func (o *Ops) store(ctx context.Context, tx *store.Agreed, who service.APICaller, c change) error {
	kind, name, old, next := c.kind, c.name, c.old, c.next
	rows, err := tx.SettingsUnder(ctx, prefix(name))
	if err != nil {
		return err
	}
	have, err := fromRows(name, rows)
	if err != nil {
		return err
	}
	switch {
	case old == nil && len(have) > 0:
		// Keys of a mirror that is not in force, which did not pass the checks at the start: the new mirror
		// replaces them, and the entry names each old value.
		old = have
	case old != nil && !equal(have, old):
		return errChanged
	}
	if _, err := tx.DeleteSettingsUnder(ctx, prefix(name)); err != nil {
		return err
	}
	now := o.api.Now()
	for _, r := range next.rows(name, audit.Token(who.TokenID()).String(), now) {
		if err := tx.SetSetting(ctx, r); err != nil {
			return err
		}
	}
	return o.api.AppendAudit(ctx, tx, who, audit.Event{Kind: kind, Mirror: name, Reason: next.text("policy.reason"),
		Changes: changes(name, old, next), Notes: c.notes})
}

var errChanged = service.NewProblem(service.ProblemPreconditionFailed, "the mirror changed since it was read; read "+
	"it again and decide again")

// changes lists every key whose value differs between old and next, with both values as the audit log keeps them.
func changes(name string, old, next Keys) []audit.Change {
	all := Keys{}
	for k, v := range old {
		all[k] = v
	}
	for k, v := range next {
		all[k] = v
	}
	var out []audit.Change
	for _, key := range all.sorted() {
		a, b := auditValue(key, old[key]), auditValue(key, next[key])
		if a != b {
			out = append(out, audit.Change{Key: prefix(name) + key, Old: a, New: b})
		}
	}
	return out
}

// auditValue is a value as the audit log keeps it: a text as it is, a flag or a list as JSON, and the CA as the
// SHA-256 of its PEM, whose lines the audit log does not take; "" for a key that is not set.
func auditValue(key string, v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		if key == "upstream_ca_pem" {
			sum := sha256.Sum256([]byte(x))
			return "(content) sha256 " + hex.EncodeToString(sum[:])
		}
		return x
	}
	b, _ := json.Marshal(v)
	return string(b)
}
