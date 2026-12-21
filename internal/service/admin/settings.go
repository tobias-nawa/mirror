// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package admin

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/pins"
	"github.com/tobias-nawa/mirror/internal/service/settings"
)

// The types of pins, settings, and private namespaces.
type (
	PinView          = pins.View
	PinPage          = service.Page[pins.View]
	PinRequest       = pins.Request
	SettingsView     = settings.View
	Setting          = settings.Setting
	Namespace        = settings.Namespace
	NamespacePage    = service.Page[settings.Namespace]
	NamespaceRequest = settings.NamespaceRequest
)

// The query parameters of listPins, listSettings, and listPrivateNamespaces.
var (
	PinParams       = pins.ListParams
	SettingsParams  = settings.ListParams
	NamespaceParams = settings.NamespaceParams
)

// PinPath is the path of a pin.
func PinPath(id string) string { return pins.Path(id) }

// NamespacePath is the path of a private namespace.
func NamespacePath(id string) string { return settings.NamespacePath(id) }

// ListPins returns one page of the pins of the config file and the database.
func (o *Ops) ListPins(ctx context.Context, who Caller, q Query) (PinPage, error) {
	return o.pins.List(ctx, who, q)
}

// GetPin returns one pin.
func (o *Ops) GetPin(ctx context.Context, who Caller, id string) (PinView, error) {
	return o.pins.Get(ctx, who, id)
}

// CreatePin adds a pin; body decodes it after the check of the scope.
func (o *Ops) CreatePin(ctx context.Context, who Caller, body func(*PinRequest) error) (PinView, error) {
	return o.pins.Create(ctx, who, body)
}

// DeletePin removes a pin; ifMatch are the If-Match headers of the request.
func (o *Ops) DeletePin(ctx context.Context, who Caller, id string, ifMatch []string) error {
	return o.pins.Delete(ctx, who, id, ifMatch)
}

// ListSettings returns every setting in force.
func (o *Ops) ListSettings(_ context.Context, who Caller, q Query) (SettingsView, error) {
	return o.set.List(who, q)
}

// UpdateSettings changes settings of the database with a merge patch; body reads the patch after the check of the
// scope.
func (o *Ops) UpdateSettings(ctx context.Context, who Caller, ifMatch []string, body func() ([]byte, error)) (
	SettingsView, error) {
	return o.set.Update(ctx, who, ifMatch, body)
}

// ListNamespaces returns one page of the private namespaces of the config file and the database.
func (o *Ops) ListNamespaces(ctx context.Context, who Caller, q Query) (NamespacePage, error) {
	return o.set.ListNamespaces(ctx, who, q)
}

// GetNamespace returns one private namespace.
func (o *Ops) GetNamespace(ctx context.Context, who Caller, id string) (Namespace, error) {
	return o.set.GetNamespace(ctx, who, id)
}

// CreateNamespace adds a private namespace; body decodes it after the check of the scope.
func (o *Ops) CreateNamespace(ctx context.Context, who Caller, body func(*NamespaceRequest) error) (Namespace,
	error) {
	return o.set.CreateNamespace(ctx, who, body)
}

// DeleteNamespace removes a private namespace; ifMatch are the If-Match headers of the request.
func (o *Ops) DeleteNamespace(ctx context.Context, who Caller, id string, ifMatch []string) error {
	return o.set.DeleteNamespace(ctx, who, id, ifMatch)
}
