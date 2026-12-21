// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package mirrors holds the operations of the API on mirrors (docs/concepts/08-api.md; docs/concepts/07-configuration.md;
// docs/screens/mirror-add.md, mirror-detail.md, mirrors-list.md, and client-setup.md): list and read the mirrors as a
// client sees them, read every key of one with its source, add, change, and remove a mirror, and the client setup.
//
// A mirror of the config file is read only. A mirror of the database is stored as settings, one per key under
// mirrors.<name>., and passes the checks of the config file before it is stored (see load), so the API takes no
// mirror that the start would refuse. A new or changed upstream gets one test request through the SSRF-safe client
// of the mirror. A change is in force on the node from the next request: the operation builds the settings that it
// leaves and hands them to service.API.ChangeMirrors with the change, which commits the change with its audit log
// entry and only then puts the settings in force. No secret is stored: upstream credentials ship with decision 0026.
package mirrors

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

// The scopes of docs/concepts/05-roles-and-auth.md and docs/concepts/08-api.md, "Scopes of reads".
const (
	scopeRead     = "packages.read"
	scopeSettings = "settings.read"
	scopeWrite    = "mirrors.write"
	scopePolicy   = "policy.write"
	scopeCache    = "cache.write"
)

// mirrorName is the form of a mirror name (MirrorName of api/openapi.yaml).
var mirrorName = service.MirrorNamePattern

// ConfigPath is the path of getMirrorConfig of the mirror name, for Location and for existing.
func ConfigPath(name string) string { return "/api/v1/mirrors/" + name + "/config" }

// ListParams are the query parameters of listMirrors.
var ListParams = []string{"type", "sort", "limit", "cursor"}

// Ops are the operations on mirrors.
type Ops struct {
	api *service.API
}

// New returns the operations on the API part of the core.
func New(api *service.API) *Ops { return &Ops{api: api} }

var errNoMirror = service.NewProblem(service.ProblemNotFound, "no mirror has this name; list the mirrors for "+
	"their names")

// find returns the mirror name of the settings in force. A name that is not one gets not-found, as one that does not
// exist.
func (o *Ops) find(name string) (*config.Settings, *config.Mirror, error) {
	s := o.api.Settings()
	if !validName(name) {
		return nil, nil, errNoMirror
	}
	m := s.Mirrors[name]
	if m == nil {
		return nil, nil, errNoMirror
	}
	return s, m, nil
}

// List returns one page of the mirrors as a client sees them (listMirrors).
func (o *Ops) List(ctx context.Context, who service.APICaller, q service.Query) (service.Page[View], error) {
	if err := o.api.Require(who, scopeRead); err != nil {
		return service.Page[View]{}, err
	}
	typ, err := q.Enum("type", "", "go", "pypi", "npm", "oci", "cargo", "maven", "nuget", "rpm", "apt", "apk",
		"pacman")
	if err != nil {
		return service.Page[View]{}, err
	}
	sort, err := q.Enum("sort", "name", "name", "-name", "type", "-type")
	if err != nil {
		return service.Page[View]{}, err
	}
	page, err := q.Page(service.MaxPageSize, strings.Join([]string{"mirrors", typ, sort}, "|"))
	if err != nil {
		return service.Page[View]{}, err
	}
	s := o.api.Settings()
	field, desc := service.SortOf(sort)
	var all []service.Sorted[View]
	for _, name := range slices.Sorted(maps.Keys(s.Mirrors)) {
		m := s.Mirrors[name]
		if !service.Keep(typ, m.Type) {
			continue
		}
		key := service.SortKey(name, time.Time{})
		if field == "type" {
			key = service.SortKey(m.Type, time.Time{})
		}
		all = append(all, service.Sorted[View]{Key: key, ID: name, Item: o.view(s, name, m)})
	}
	return service.PageOf(o.api, all, desc, page)
}

// Get returns one mirror as a client sees it (getMirror).
func (o *Ops) Get(ctx context.Context, who service.APICaller, name string) (View, error) {
	if err := o.api.Require(who, scopeRead); err != nil {
		return View{}, err
	}
	s, m, err := o.find(name)
	if err != nil {
		return View{}, err
	}
	return o.view(s, name, m), nil
}

// Config returns every key of one mirror with its ETag (getMirrorConfig).
func (o *Ops) Config(ctx context.Context, who service.APICaller, name string) (ConfigView, error) {
	if err := o.api.Require(who, scopeSettings, scopeWrite); err != nil {
		return ConfigView{}, err
	}
	s, m, err := o.find(name)
	if err != nil {
		return ConfigView{}, err
	}
	return configView(s, name, m), nil
}
