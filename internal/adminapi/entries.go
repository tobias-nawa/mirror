// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// The routes of the deny and allow entries. The two lists have the same schema and differ in their scopes and
// audit kinds, which the core holds.

// entryRoutes returns the four routes of list under base, with the operation ids of the schema.
func (a *api) entryRoutes(list admin.EntryList, base, noun string) []apihttp.Route {
	return []apihttp.Route{
		a.route(http.MethodGet, base, "list"+noun+"Entries", admin.EntryListParams, a.listEntries(list)),
		a.route(http.MethodPost, base, "create"+noun+"Entry", nil, a.createEntry(list)),
		a.route(http.MethodGet, base+"/{id}", "get"+noun+"Entry", nil, a.getEntry(list)),
		a.route(http.MethodDelete, base+"/{id}", "delete"+noun+"Entry", nil, a.deleteEntry(list)),
	}
}

func (a *api) listEntries(list admin.EntryList) operation {
	return func(ctx context.Context, c call) (apihttp.Answer, error) {
		p, err := a.core.ListEntries(ctx, c.who, list, c.q)
		if err != nil {
			return apihttp.Answer{}, err
		}
		out := entryPageDTO{Items: make([]entryDTO, 0, len(p.Items)), Next: p.Next}
		for _, e := range p.Items {
			out.Items = append(out.Items, entryOf(e))
		}
		return ok(out)
	}
}

func (a *api) getEntry(list admin.EntryList) operation {
	return func(ctx context.Context, c call) (apihttp.Answer, error) {
		e, err := a.core.GetEntry(ctx, c.who, list, c.r.PathValue("id"))
		if err != nil {
			return apihttp.Answer{}, err
		}
		return apihttp.Answer{Status: http.StatusOK, Body: entryOf(e), ETag: e.ETag}, nil
	}
}

// createEntry adds an entry: 201 with Location, ETag, and the entry.
func (a *api) createEntry(list admin.EntryList) operation {
	return func(ctx context.Context, c call) (apihttp.Answer, error) {
		e, err := a.core.CreateEntry(ctx, c.who, list, func(req *admin.EntryRequest) error {
			var b entryBody
			if err := apihttp.ReadJSON(c.r, &b); err != nil {
				return err
			}
			*req = admin.EntryRequest(b)
			return nil
		})
		if err != nil {
			return apihttp.Answer{}, err
		}
		return apihttp.Answer{Status: http.StatusCreated, Body: entryOf(e), ETag: e.ETag,
			Location: admin.EntryPath(list, e.ID)}, nil
	}
}

func (a *api) deleteEntry(list admin.EntryList) operation {
	return func(ctx context.Context, c call) (apihttp.Answer, error) {
		err := a.core.DeleteEntry(ctx, c.who, list, c.r.PathValue("id"), c.r.Header.Values("If-Match"))
		if err != nil {
			return apihttp.Answer{}, err
		}
		return apihttp.Answer{Status: http.StatusNoContent}, nil
	}
}

// entryBody is the schema DenyEntryCreate and AllowEntryCreate. Its fields are those of admin.EntryRequest, in the
// same order, so one converts to the other.
type entryBody struct {
	Type    string `json:"type"`
	Mirror  string `json:"mirror"`
	Package string `json:"package"`
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

// entryDTO is the schema DenyEntry. Its members up to etag are those the core hashes for the ETag, in the same
// order, so the ETag is the sha256 of this answer without etag.
type entryDTO struct {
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
	ETag      string `json:"etag"`
}

type entryPageDTO struct {
	Items []entryDTO `json:"items"`
	Next  string     `json:"next_cursor,omitempty"`
}

func entryOf(e admin.EntryView) entryDTO {
	return entryDTO{ID: e.ID, Type: e.Type, Mirror: e.Mirror, Package: e.Package, Version: e.Version,
		Reason: e.Reason, Source: e.Source, InForce: e.InForce, CreatedBy: e.CreatedBy,
		CreatedAt: apihttp.TimeText(e.CreatedAt),
		ETag:      e.ETag}
}
