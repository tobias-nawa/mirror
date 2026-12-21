// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// The paths of storage, quarantine, and the releases of reported versions.
const (
	blobsPath      = "/api/v1/storage/blobs"
	quarantinePath = "/api/v1/quarantine"
	releasesPath   = "/api/v1/malware-releases"
)

// storageRoutes are the routes of storage and quarantine, the releases of reported versions, and the export of the
// audit log. The export and the download of a file in quarantine send large bodies: their time limit is the 30
// minutes of the write timeout (docs/concepts/08-api.md, "Limits").
func (a *api) storageRoutes() []apihttp.Route {
	export := a.longRoute(http.MethodGet, "/api/v1/audit/export", "exportAuditEntries", admin.ExportParams,
		a.exportAudit)
	content := a.longRoute(http.MethodGet, quarantinePath+"/{sha256}/content", "getQuarantinedFileContent", nil,
		a.quarantinedContent)
	return []apihttp.Route{
		a.route(http.MethodGet, "/api/v1/storage", "getStorage", nil, a.storage),
		a.route(http.MethodGet, blobsPath, "listBlobs", admin.BlobParams, a.listBlobs),
		a.route(http.MethodGet, blobsPath+"/{sha256}/uses", "listBlobUses", admin.BlobUseParams, a.listBlobUses),
		a.route(http.MethodDelete, blobsPath+"/{sha256}", "evictBlob", nil, a.evictBlob),
		a.route(http.MethodGet, quarantinePath, "listQuarantinedFiles", admin.QuarantineParams, a.listQuarantined),
		a.route(http.MethodGet, quarantinePath+"/{sha256}", "getQuarantinedFile", nil, a.getQuarantined),
		a.route(http.MethodDelete, quarantinePath+"/{sha256}", "deleteQuarantinedFile", nil, a.deleteQuarantined),
		content,
		a.route(http.MethodGet, releasesPath, "listMalwareReleases", admin.ReleaseParams, a.listReleases),
		a.route(http.MethodPost, releasesPath, "createMalwareRelease", nil, a.createRelease),
		a.route(http.MethodGet, releasesPath+"/{id}", "getMalwareRelease", nil, a.getRelease),
		a.route(http.MethodDelete, releasesPath+"/{id}", "deleteMalwareRelease", nil, a.deleteRelease),
		export,
	}
}

// longRoute is route with the time limit of an export in place of the time limit of a call.
func (a *api) longRoute(method, pattern, op string, params []string, fn operation) apihttp.Route {
	r := a.route(method, pattern, op, params, fn)
	r.Handler = a.handlerWithin(op, params, admin.ExportTimeout, fn)
	return r
}

// pageDTO is a page of a list whose items the core holds in the form of the schema.
type pageDTO[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next_cursor,omitempty"`
}

func pageOf[T any](items []T, next string) pageDTO[T] {
	return pageDTO[T]{Items: append([]T{}, items...), Next: next}
}

func (a *api) storage(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.Storage(ctx, c.who)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: v}, nil
}

func (a *api) listBlobs(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListBlobs(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: pageOf(p.Items, p.Next)}, nil
}

func (a *api) listBlobUses(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListBlobUses(ctx, c.who, c.r.PathValue("sha256"), c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: pageOf(p.Items, p.Next)}, nil
}

func (a *api) listQuarantined(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListQuarantined(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: pageOf(p.Items, p.Next)}, nil
}

func (a *api) getQuarantined(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.GetQuarantined(ctx, c.who, c.r.PathValue("sha256"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: v, ETag: v.ETag}, nil
}

func (a *api) evictBlob(ctx context.Context, c call) (apihttp.Answer, error) {
	return noContent(a.core.EvictBlob(ctx, c.who, c.r.PathValue("sha256")))
}

func (a *api) deleteQuarantined(ctx context.Context, c call) (apihttp.Answer, error) {
	err := a.core.DeleteQuarantined(ctx, c.who, c.r.PathValue("sha256"), c.r.Header.Values("If-Match"))
	return noContent(err)
}

func noContent(err error) (apihttp.Answer, error) {
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusNoContent}, nil
}

// quarantinedContent sends a file in quarantine as it is, as a download named by its sha256: no name from the
// upstream reaches a header, the client never shows the bytes inline, and a browser that opens them anyway runs them
// in a sandbox (docs/concepts/08-api.md, "Format").
func (a *api) quarantinedContent(ctx context.Context, c call) (apihttp.Answer, error) {
	d, err := a.core.QuarantinedContent(ctx, c.who, c.r.PathValue("sha256"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, ContentType: "application/octet-stream", Stream: d.Write,
		Length: d.Size, Disposition: "attachment; filename=" + d.Name, Sandbox: true}, nil
}

func (a *api) listReleases(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListReleases(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: pageOf(p.Items, p.Next)}, nil
}

func (a *api) getRelease(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.GetRelease(ctx, c.who, c.r.PathValue("id"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: v, ETag: v.ETag}, nil
}

// releaseBody is the schema MalwareReleaseCreate.
type releaseBody struct {
	Mirror  string `json:"mirror"`
	Package string `json:"package"`
	Version string `json:"version"`
	Owner   string `json:"owner"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
}

// createRelease releases a reported version: 201 with Location, ETag, and the release.
func (a *api) createRelease(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.CreateRelease(ctx, c.who, func(req *admin.ReleaseRequest) error {
		var b releaseBody
		if err := apihttp.ReadJSON(c.r, &b); err != nil {
			return err
		}
		expires, err := apihttp.BodyTime("/expires", b.Expires)
		if err != nil {
			return err
		}
		*req = admin.ReleaseRequest{Mirror: b.Mirror, Package: b.Package, Version: b.Version, Owner: b.Owner,
			Reason: b.Reason, Expires: expires}
		return nil
	})
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusCreated, Body: v, ETag: v.ETag, Location: admin.ReleasePath(v.ID)}, nil
}

func (a *api) deleteRelease(ctx context.Context, c call) (apihttp.Answer, error) {
	return noContent(a.core.DeleteRelease(ctx, c.who, c.r.PathValue("id"), c.r.Header.Values("If-Match")))
}

// exportAudit streams the export of the audit log as JSON Lines, a download named by the node and the time.
func (a *api) exportAudit(ctx context.Context, c call) (apihttp.Answer, error) {
	e, err := a.core.ExportAudit(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, ContentType: "application/jsonl", Stream: e.Write,
		Disposition: "attachment; filename=" + e.Name}, nil
}
