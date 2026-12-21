// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package admin

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/mirrors"
)

// The types of the keys of a mirror and their changes.
type (
	MirrorConfig  = mirrors.ConfigView
	MirrorCreate  = mirrors.CreateRequest
	MirrorPatch   = mirrors.PatchRequest
	MirrorKeys    = mirrors.Keys
	MirrorSetting = mirrors.EffectiveValue
	MirrorView    = mirrors.View
	MirrorPage    = service.Page[mirrors.View]
	ClientSetup   = mirrors.ClientSetup
)

// MirrorListParams are the query parameters of listMirrors.
var MirrorListParams = mirrors.ListParams

// ListMirrors returns one page of the mirrors, as the admin web UI lists them.
func (o *Ops) ListMirrors(ctx context.Context, who Caller, q Query) (MirrorPage, error) {
	return o.mi.List(ctx, who, q)
}

// GetMirror returns one mirror as a client sees it.
func (o *Ops) GetMirror(ctx context.Context, who Caller, name string) (MirrorView, error) {
	return o.mi.Get(ctx, who, name)
}

// ClientSetup returns the address of a mirror and the settings of its client.
func (o *Ops) ClientSetup(ctx context.Context, who Caller, name string) (ClientSetup, error) {
	return o.mi.ClientSetup(ctx, who, name)
}

// CACertificate returns the CA certificate in PEM that the clients of the repository port trust.
func (o *Ops) CACertificate(context.Context) ([]byte, error) { return o.api.CACertificate() }

// MirrorConfigPath is the path of the keys of a mirror.
func MirrorConfigPath(name string) string { return mirrors.ConfigPath(name) }

// MirrorConfig returns every key of a mirror with its ETag.
func (o *Ops) MirrorConfig(ctx context.Context, who Caller, name string) (MirrorConfig, error) {
	return o.mi.Config(ctx, who, name)
}

// CreateMirror adds a mirror; body decodes the request after the check of the scope.
func (o *Ops) CreateMirror(ctx context.Context, who Caller, body func(*MirrorCreate) error) (MirrorConfig, error) {
	return o.mi.Create(ctx, who, body)
}

// UpdateMirror changes the keys of a mirror with a merge patch; body decodes the patch after the check of the scope.
func (o *Ops) UpdateMirror(ctx context.Context, who Caller, name string, ifMatch []string,
	body func(*MirrorPatch) error) (MirrorConfig, error) {
	return o.mi.Update(ctx, who, name, ifMatch, body)
}

// UpdateMirrorPolicy changes the keys of the policy table of a mirror, as the form Edit policy sends them: policy.write
// for keys of the policy table alone, and mirrors.write as well for any other key.
func (o *Ops) UpdateMirrorPolicy(ctx context.Context, who Caller, name string, ifMatch []string,
	patch MirrorPatch) (MirrorConfig, error) {
	return o.mi.UpdatePolicy(ctx, who, name, ifMatch, patch)
}

// DeleteMirror removes a mirror of the database; ifMatch are the If-Match headers of the request.
func (o *Ops) DeleteMirror(ctx context.Context, who Caller, name string, ifMatch []string) error {
	return o.mi.Delete(ctx, who, name, ifMatch)
}

// MirrorKeysOf returns the members of a decoded body of a mirror as keys, without the members in skip.
func MirrorKeysOf(v any, skip ...string) (MirrorKeys, error) { return mirrors.KeysOf(v, skip...) }
