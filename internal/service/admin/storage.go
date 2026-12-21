// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package admin

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/malware"
	"github.com/tobias-nawa/mirror/internal/service/storage"
)

// The types of storage, quarantine, the releases of reported versions, and the export of the audit log.
type (
	StorageView     = storage.StorageView
	BlobView        = storage.BlobView
	BlobPage        = service.Page[storage.BlobView]
	BlobUseView     = storage.BlobUseView
	BlobUsePage     = service.Page[storage.BlobUseView]
	QuarantinedView = storage.QuarantinedView
	QuarantinedPage = service.Page[storage.QuarantinedView]
	Download        = storage.Download
	ReleaseView     = malware.ReleaseView
	ReleasePage     = service.Page[malware.ReleaseView]
	ReleaseRequest  = malware.CreateRequest
	AuditExport     = service.AuditFile
)

// The query parameters of the lists of storage, quarantine, and releases, and of the export.
var (
	BlobParams       = storage.BlobParams
	BlobUseParams    = storage.BlobUseParams
	QuarantineParams = storage.QuarantineParams
	ReleaseParams    = malware.ReleaseParams
	ExportParams     = service.ExportParams
)

// ExportTimeout is the time limit of the export of the audit log.
const ExportTimeout = service.ExportTimeout

// ReleasePath is the path of a release.
func ReleasePath(id string) string { return malware.ReleasePath(id) }

// Storage returns the storage of this node (getStorage).
func (o *Ops) Storage(ctx context.Context, who Caller) (StorageView, error) {
	return o.st.GetStorage(ctx, who)
}

// ListBlobs returns one page of the blobs of this node (listBlobs).
func (o *Ops) ListBlobs(ctx context.Context, who Caller, q Query) (BlobPage, error) {
	return o.st.ListBlobs(ctx, who, q)
}

// ListBlobUses returns one page of the files that use a blob (listBlobUses).
func (o *Ops) ListBlobUses(ctx context.Context, who Caller, sha256 string, q Query) (BlobUsePage, error) {
	return o.st.ListBlobUses(ctx, who, sha256, q)
}

// EvictBlob evicts a blob from the cache of this node (evictBlob).
func (o *Ops) EvictBlob(ctx context.Context, who Caller, sha256 string) error {
	return o.st.EvictBlob(ctx, who, sha256)
}

// ListQuarantined returns one page of the files in quarantine (listQuarantinedFiles).
func (o *Ops) ListQuarantined(ctx context.Context, who Caller, q Query) (QuarantinedPage, error) {
	return o.st.ListQuarantined(ctx, who, q)
}

// GetQuarantined returns one file in quarantine (getQuarantinedFile).
func (o *Ops) GetQuarantined(ctx context.Context, who Caller, sha256 string) (QuarantinedView, error) {
	return o.st.GetQuarantined(ctx, who, sha256)
}

// DeleteQuarantined deletes a file in quarantine (deleteQuarantinedFile).
func (o *Ops) DeleteQuarantined(ctx context.Context, who Caller, sha256 string, ifMatch []string) error {
	return o.st.DeleteQuarantined(ctx, who, sha256, ifMatch)
}

// QuarantinedContent opens a file in quarantine for a download (getQuarantinedFileContent).
func (o *Ops) QuarantinedContent(ctx context.Context, who Caller, sha256 string) (Download, error) {
	return o.st.QuarantinedContent(ctx, who, sha256)
}

// ListReleases returns one page of the releases of reported versions (listMalwareReleases).
func (o *Ops) ListReleases(ctx context.Context, who Caller, q Query) (ReleasePage, error) {
	return o.mw.List(ctx, who, q)
}

// GetRelease returns one release (getMalwareRelease).
func (o *Ops) GetRelease(ctx context.Context, who Caller, id string) (ReleaseView, error) {
	return o.mw.Get(ctx, who, id)
}

// CreateRelease releases a reported version (createMalwareRelease); body decodes it after the check of the scope.
func (o *Ops) CreateRelease(ctx context.Context, who Caller, body func(*ReleaseRequest) error) (ReleaseView, error) {
	return o.mw.Create(ctx, who, body)
}

// DeleteRelease removes a release (deleteMalwareRelease).
func (o *Ops) DeleteRelease(ctx context.Context, who Caller, id string, ifMatch []string) error {
	return o.mw.Delete(ctx, who, id, ifMatch)
}

// ExportAudit checks an export of the audit log (exportAuditEntries); its Write writes the lines.
func (o *Ops) ExportAudit(ctx context.Context, who Caller, q Query) (AuditExport, error) {
	return o.api.ExportAuditFile(ctx, who, q)
}
