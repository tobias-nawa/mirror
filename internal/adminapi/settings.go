// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// The routes of the pins, the settings, and the private namespaces.

func (a *api) settingsRoutes() []apihttp.Route {
	const pins, namespaces, settings = "/api/v1/pins", "/api/v1/private-namespaces", "/api/v1/settings"
	return []apihttp.Route{
		a.route(http.MethodGet, pins, "listPins", admin.PinParams, a.listPins),
		a.route(http.MethodPost, pins, "createPin", nil, a.createPin),
		a.route(http.MethodGet, pins+"/{id}", "getPin", nil, a.getPin),
		a.route(http.MethodDelete, pins+"/{id}", "deletePin", nil, a.deletePin),
		a.route(http.MethodGet, namespaces, "listPrivateNamespaces", admin.NamespaceParams, a.listNamespaces),
		a.route(http.MethodPost, namespaces, "createPrivateNamespace", nil, a.createNamespace),
		a.route(http.MethodGet, namespaces+"/{id}", "getPrivateNamespace", nil, a.getNamespace),
		a.route(http.MethodDelete, namespaces+"/{id}", "deletePrivateNamespace", nil, a.deleteNamespace),
		a.route(http.MethodGet, settings, "listSettings", admin.SettingsParams, a.listSettings),
		a.route(http.MethodPatch, settings, "updateSettings", nil, a.updateSettings),
	}
}

// pinDTO is the schema Pin, member by member in the order of the ETag of the core.
type pinDTO struct {
	ID       string `json:"id"`
	Mirror   string `json:"mirror"`
	Package  string `json:"package"`
	Version  string `json:"version,omitempty"`
	Source   string `json:"source"`
	PinnedBy string `json:"pinned_by,omitempty"`
	PinnedAt string `json:"pinned_at,omitempty"`
	ETag     string `json:"etag"`
}

func pinOf(v admin.PinView) pinDTO {
	d := pinDTO{ID: v.ID, Mirror: v.Mirror, Package: v.Package, Version: v.Version, Source: v.Source,
		PinnedBy: v.PinnedBy, ETag: v.ETag}
	if !v.PinnedAt.IsZero() {
		d.PinnedAt = apihttp.TimeText(v.PinnedAt)
	}
	return d
}

// pinPageDTO is the schema PinPage.
type pinPageDTO struct {
	Items []pinDTO `json:"items"`
	Next  string   `json:"next_cursor,omitempty"`
}

func (a *api) listPins(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListPins(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	out := pinPageDTO{Items: []pinDTO{}, Next: p.Next}
	for _, v := range p.Items {
		out.Items = append(out.Items, pinOf(v))
	}
	return ok(out)
}

func (a *api) getPin(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.GetPin(ctx, c.who, c.r.PathValue("id"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: pinOf(v), ETag: v.ETag}, nil
}

// pinBody is the schema PinCreate.
type pinBody struct {
	Mirror  string `json:"mirror"`
	Package string `json:"package"`
	Version string `json:"version"`
}

func (a *api) createPin(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.CreatePin(ctx, c.who, func(req *admin.PinRequest) error {
		var b pinBody
		if err := apihttp.ReadJSON(c.r, &b); err != nil {
			return err
		}
		*req = admin.PinRequest{Mirror: b.Mirror, Package: b.Package, Version: b.Version}
		return nil
	})
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusCreated, Body: pinOf(v), ETag: v.ETag, Location: admin.PinPath(v.ID)},
		nil
}

func (a *api) deletePin(ctx context.Context, c call) (apihttp.Answer, error) {
	if err := a.core.DeletePin(ctx, c.who, c.r.PathValue("id"), c.r.Header.Values("If-Match")); err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusNoContent}, nil
}

// namespaceDTO is the schema PrivateNamespace, member by member in the order of the ETag of the core.
type namespaceDTO struct {
	admin.Namespace
	ETag string `json:"etag"`
}

// namespacePageDTO is the schema PrivateNamespacePage.
type namespacePageDTO struct {
	Items []namespaceDTO `json:"items"`
	Next  string         `json:"next_cursor,omitempty"`
}

func (a *api) listNamespaces(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListNamespaces(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	out := namespacePageDTO{Items: []namespaceDTO{}, Next: p.Next}
	for _, v := range p.Items {
		out.Items = append(out.Items, namespaceDTO{v, v.ETag})
	}
	return ok(out)
}

func (a *api) getNamespace(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.GetNamespace(ctx, c.who, c.r.PathValue("id"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: namespaceDTO{v, v.ETag}, ETag: v.ETag}, nil
}

// namespaceBody is the schema PrivateNamespaceCreate.
type namespaceBody struct {
	Type      string `json:"type"`
	Namespace string `json:"namespace"`
}

func (a *api) createNamespace(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.CreateNamespace(ctx, c.who, func(req *admin.NamespaceRequest) error {
		var b namespaceBody
		if err := apihttp.ReadJSON(c.r, &b); err != nil {
			return err
		}
		*req = admin.NamespaceRequest{Type: b.Type, Namespace: b.Namespace}
		return nil
	})
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusCreated, Body: namespaceDTO{v, v.ETag}, ETag: v.ETag,
		Location: admin.NamespacePath(v.ID)}, nil
}

func (a *api) deleteNamespace(ctx context.Context, c call) (apihttp.Answer, error) {
	if err := a.core.DeleteNamespace(ctx, c.who, c.r.PathValue("id"), c.r.Header.Values("If-Match")); err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusNoContent}, nil
}

// settingsDTO is the schema Settings.
type settingsDTO struct {
	Settings map[string]admin.Setting `json:"settings"`
}

func (a *api) listSettings(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.ListSettings(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: settingsDTO{v.Settings}, ETag: v.ETag}, nil
}

func (a *api) updateSettings(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.UpdateSettings(ctx, c.who, c.r.Header.Values("If-Match"), func() ([]byte, error) {
		return apihttp.ReadMergePatchRaw(c.r)
	})
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: settingsDTO{v.Settings}, ETag: v.ETag}, nil
}
