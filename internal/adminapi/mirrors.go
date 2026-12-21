// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// The routes that add, read, change, and remove the keys of a mirror. listMirrors, getMirror, and getClientSetup
// are routes of the user API, which the admin port serves too. The core holds the views in the form of the schema,
// so a route writes them as they are.

func (a *api) mirrorRoutes() []apihttp.Route {
	const config = "/api/v1/mirrors/{mirror}/config"
	return []apihttp.Route{
		a.route(http.MethodPost, "/api/v1/mirrors", "createMirror", nil, a.createMirror),
		a.route(http.MethodGet, config, "getMirrorConfig", nil, a.getMirrorConfig),
		a.route(http.MethodPatch, config, "updateMirror", nil, a.updateMirror),
		a.route(http.MethodDelete, config, "deleteMirror", nil, a.deleteMirror),
	}
}

// policyBody is the schema PolicyTable; a nil pointer is a member the body left out.
type policyBody struct {
	Cooldown                     *string   `json:"cooldown,omitempty"`
	DryRun                       *bool     `json:"dry_run,omitempty"`
	DryRunUntil                  *string   `json:"dry_run_until,omitempty"`
	DryRunUntilReason            *string   `json:"dry_run_until_reason,omitempty"`
	DryRunUntilOwner             *string   `json:"dry_run_until_owner,omitempty"`
	InstallScripts               *string   `json:"install_scripts,omitempty"`
	ExternalSources              *string   `json:"external_sources,omitempty"`
	ExternalSourcesReason        *string   `json:"external_sources_reason,omitempty"`
	ExternalSourcesOwner         *string   `json:"external_sources_owner,omitempty"`
	Reason                       *string   `json:"reason,omitempty"`
	ServePrivateNamespaces       *[]string `json:"serve_private_namespaces,omitempty"`
	ServePrivateNamespacesReason *string   `json:"serve_private_namespaces_reason,omitempty"`
	ServePrivateNamespacesOwner  *string   `json:"serve_private_namespaces_owner,omitempty"`
}

// cacheBody is the schema CacheTable.
type cacheBody struct {
	Mode            *string `json:"mode,omitempty"`
	MaxSize         *string `json:"max_size,omitempty"`
	MaxUnused       *string `json:"max_unused,omitempty"`
	MaxArtifactSize *string `json:"max_artifact_size,omitempty"`
	MetadataTTL     *string `json:"metadata_ttl,omitempty"`
	StaleIfDown     *string `json:"stale_if_down,omitempty"`
}

// mirrorKeysBody are the members that the schemas MirrorCreate and MirrorPatch share.
type mirrorKeysBody struct {
	Upstream                  *string   `json:"upstream,omitempty"`
	UpstreamAuth              *string   `json:"upstream_auth,omitempty"`
	UpstreamUser              *string   `json:"upstream_user,omitempty"`
	UpstreamSecret            *string   `json:"upstream_secret,omitempty"`
	UpstreamPrivateHost       *string   `json:"upstream_private_host,omitempty"`
	UpstreamCAPEM             *string   `json:"upstream_ca_pem,omitempty"`
	UpstreamPlainHTTP         *bool     `json:"upstream_plain_http,omitempty"`
	UpstreamFileHosts         *[]string `json:"upstream_file_hosts,omitempty"`
	PullWithoutToken          *bool     `json:"pull_without_token,omitempty"`
	UpstreamPrivateHostReason *string   `json:"upstream_private_host_reason,omitempty"`
	UpstreamPrivateHostOwner  *string   `json:"upstream_private_host_owner,omitempty"`
	UpstreamPlainHTTPReason   *string   `json:"upstream_plain_http_reason,omitempty"`
	UpstreamPlainHTTPOwner    *string   `json:"upstream_plain_http_owner,omitempty"`
	UpstreamFileHostsReason   *string   `json:"upstream_file_hosts_reason,omitempty"`
	UpstreamFileHostsOwner    *string   `json:"upstream_file_hosts_owner,omitempty"`
	PullWithoutTokenReason    *string   `json:"pull_without_token_reason,omitempty"`
	PullWithoutTokenOwner     *string   `json:"pull_without_token_owner,omitempty"`
}

// mirrorCreateBody is the schema MirrorCreate.
type mirrorCreateBody struct {
	Name *string `json:"name,omitempty"`
	Type *string `json:"type,omitempty"`
	mirrorKeysBody
	Policy *policyBody `json:"policy,omitempty"`
	Cache  *cacheBody  `json:"cache,omitempty"`
}

// createMirror adds a mirror: 201 with Location, the ETag, and every key of the mirror.
func (a *api) createMirror(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.CreateMirror(ctx, c.who, func(req *admin.MirrorCreate) error {
		var b mirrorCreateBody
		if err := apihttp.ReadJSON(c.r, &b); err != nil {
			return err
		}
		k, err := admin.MirrorKeysOf(b, "name", "upstream_secret")
		if err != nil {
			return admin.NewProblem(admin.ProblemInvalidRequest, "a member has another type than the schema says")
		}
		*req = admin.MirrorCreate{Keys: k, Secret: b.UpstreamSecret}
		if b.Name != nil {
			req.Name = *b.Name
		}
		return nil
	})
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusCreated, Body: v, ETag: v.ETag, Location: admin.MirrorConfigPath(v.Name)},
		nil
}

func mirrorConfigAnswer(v admin.MirrorConfig, err error) (apihttp.Answer, error) {
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: v, ETag: v.ETag}, nil
}

func (a *api) getMirrorConfig(ctx context.Context, c call) (apihttp.Answer, error) {
	return mirrorConfigAnswer(a.core.MirrorConfig(ctx, c.who, c.r.PathValue("mirror")))
}

// updateMirror changes the keys of a mirror with a merge patch, whose null members remove a value.
func (a *api) updateMirror(ctx context.Context, c call) (apihttp.Answer, error) {
	return mirrorConfigAnswer(a.core.UpdateMirror(ctx, c.who, c.r.PathValue("mirror"), c.r.Header.Values("If-Match"),
		func(req *admin.MirrorPatch) error {
			var b mirrorKeysBody
			nulls, err := apihttp.ReadMergePatchNulls(c.r, &b)
			if err != nil {
				return err
			}
			k, err := admin.MirrorKeysOf(b, "upstream_secret")
			if err != nil {
				return admin.NewProblem(admin.ProblemInvalidRequest, "a member has another type than the schema says")
			}
			*req = admin.MirrorPatch{Set: k, Null: nulls, Secret: b.UpstreamSecret}
			return nil
		}))
}

func (a *api) deleteMirror(ctx context.Context, c call) (apihttp.Answer, error) {
	if err := a.core.DeleteMirror(ctx, c.who, c.r.PathValue("mirror"), c.r.Header.Values("If-Match")); err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusNoContent}, nil
}
