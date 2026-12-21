// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strings"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// QuarantinedView is a file in quarantine as the API shows it (QuarantinedFile of api/openapi.yaml): a quarantine
// mark, a file that this node keeps under quarantine/, or both.
type QuarantinedView struct {
	SHA256           string   `json:"sha256"`
	Cause            string   `json:"cause"`
	ExpectedSHA256   string   `json:"expected_sha256,omitempty"`
	Size             *int64   `json:"size,omitempty"`
	Type             string   `json:"type,omitempty"`
	Package          string   `json:"package,omitempty"`
	Version          string   `json:"version,omitempty"`
	Report           string   `json:"report,omitempty"`
	Mirrors          []string `json:"mirrors,omitempty"`
	MirrorsTruncated bool     `json:"mirrors_truncated,omitempty"`
	MovedAt          string   `json:"moved_at"`
	// Present is node state (x-mirror-node-state), so the ETag leaves it out.
	Present bool   `json:"present"`
	ETag    string `json:"etag,omitempty"`

	// movedAt is what a list sorts by.
	movedAt int64
}

// etagOf is the strong entity tag of v: the first 32 hex digits of the sha256 of its JSON without etag and present
// (docs/concepts/08-api.md, "Changes").
func etagOf(v QuarantinedView) string {
	v.ETag, v.Present = "", false
	b, _ := json.Marshal(struct {
		QuarantinedView
		Present bool `json:"present,omitempty"`
	}{QuarantinedView: v})
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// view is q as the API shows it; present says whether this node holds a copy.
func view(q store.Quarantined, present bool) QuarantinedView {
	v := QuarantinedView{SHA256: q.SHA256, Cause: q.Cause, ExpectedSHA256: q.Expected, Type: q.Mark.Type,
		Package: q.Mark.Package, Version: q.Mark.Version, Report: q.Mark.Report, Mirrors: q.Mirrors,
		MirrorsTruncated: q.More, MovedAt: timeText(q.MovedAt), Present: present, movedAt: q.MovedAt.UnixMicro()}
	if q.Size >= 0 {
		size := q.Size
		v.Size = &size
	}
	v.ETag = etagOf(v)
	return v
}

// present reports whether this node holds a copy of the file sum. A node without a storage folder holds none, and
// a copy that cannot be checked counts as none: the download then says so.
func (o *Ops) present(sum string) bool {
	blobs := o.api.Blobs()
	d, err := blob.ParseDigest(sum)
	if blobs == nil || err != nil {
		return false
	}
	ok, err := blobs.InQuarantine(d)
	return err == nil && ok
}

var errNoFile = service.NewProblem(service.ProblemNotFound, "no file in quarantine has this sha256; list the "+
	"quarantine for the names")

// readFailed is not-found for a missing row, internal otherwise.
func (o *Ops) readFailed(what string, missing, err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return missing
	}
	return o.api.ReadFailed(what, err)
}

// ListQuarantined returns one page of the files in quarantine (listQuarantinedFiles).
func (o *Ops) ListQuarantined(ctx context.Context, who service.APICaller, q service.Query) (
	service.Page[QuarantinedView], error) {
	if err := o.api.Require(who, scopeQuarantineRead); err != nil {
		return service.Page[QuarantinedView]{}, err
	}
	mirror, err := q.Text("mirror", 63, service.MirrorNamePattern)
	if err != nil {
		return service.Page[QuarantinedView]{}, err
	}
	pkg, err := q.Text("package", service.MaxNameFilter, nil)
	if err != nil {
		return service.Page[QuarantinedView]{}, err
	}
	cause, err := q.Enum("cause", "", store.CauseMalware, store.CauseBlobDamaged)
	if err != nil {
		return service.Page[QuarantinedView]{}, err
	}
	sort, err := q.Enum("sort", "-quarantined_at", "quarantined_at", "-quarantined_at")
	if err != nil {
		return service.Page[QuarantinedView]{}, err
	}
	page, err := q.Page(service.MaxPageSize, strings.Join([]string{"quarantine", mirror, pkg, cause, sort}, "|"))
	if err != nil {
		return service.Page[QuarantinedView]{}, err
	}
	rows, err := o.api.Store().QuarantinedFiles(ctx)
	if err != nil {
		return service.Page[QuarantinedView]{}, o.api.ReadFailed("the files in quarantine", err)
	}
	all := make([]service.Sorted[QuarantinedView], 0, len(rows))
	for _, r := range rows {
		if !service.Keep(pkg, r.Mark.Package) || !service.Keep(cause, r.Cause) ||
			mirror != "" && !containsMirror(r.Mirrors, mirror) {
			continue
		}
		v := view(r, o.present(r.SHA256))
		all = append(all, service.Sorted[QuarantinedView]{Key: service.SortKeyNumber(max(v.movedAt, 0)),
			ID: r.SHA256, Item: v})
	}
	_, desc := service.SortOf(sort)
	return service.PageOf(o.api, all, desc, page)
}

func containsMirror(list []string, name string) bool {
	for _, m := range list {
		if m == name {
			return true
		}
	}
	return false
}

// GetQuarantined returns one file in quarantine with its ETag (getQuarantinedFile).
func (o *Ops) GetQuarantined(ctx context.Context, who service.APICaller, sum string) (QuarantinedView, error) {
	if err := o.api.Require(who, scopeQuarantineRead); err != nil {
		return QuarantinedView{}, err
	}
	q, err := o.find(ctx, sum)
	if err != nil {
		return QuarantinedView{}, err
	}
	return view(q, o.present(sum)), nil
}

// find reads the file sum in quarantine; a name of another form is not-found, as an unknown one is.
func (o *Ops) find(ctx context.Context, sum string) (store.Quarantined, error) {
	if !shaPattern.MatchString(sum) {
		return store.Quarantined{}, errNoFile
	}
	q, err := o.api.Store().QuarantinedFile(ctx, sum)
	if err != nil {
		return store.Quarantined{}, o.readFailed("the file in quarantine", errNoFile, err)
	}
	return q, nil
}

// event is the audit log entry of kind for the file q: the package and the version where a quarantine mark names
// them, and the file by its sha256 always.
func event(kind audit.Kind, q store.Quarantined) audit.Event {
	return audit.Event{Kind: kind, Package: q.Mark.Package, Version: q.Mark.Version,
		Notes: []audit.Note{{Name: "sha256", Value: q.SHA256}, {Name: "cause", Value: q.Cause}}}
}

// DeleteQuarantined removes a file from quarantine (deleteQuarantinedFile): its quarantine mark and the record that
// this node keeps it, with the audit log entry in one transaction, and then the copy of this node. The hash record
// stays. A copy that another node keeps is removed there by its own delete.
func (o *Ops) DeleteQuarantined(ctx context.Context, who service.APICaller, sum string, ifMatch []string) error {
	if err := o.api.Require(who, scopeQuarantineWrite); err != nil {
		return err
	}
	tag, err := service.IfMatch(ifMatch)
	if err != nil {
		return err
	}
	q, err := o.find(ctx, sum)
	if err != nil {
		return err
	}
	if view(q, false).ETag != tag {
		return service.NewProblem(service.ProblemPreconditionFailed, "the file changed since it was read; read "+
			"it again and decide again")
	}
	err = o.api.Change(ctx, func(tx *store.Agreed) error {
		if err := tx.RemoveQuarantined(ctx, sum); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errNoFile
			}
			return err
		}
		if err := o.api.AppendAudit(ctx, tx, who, event(audit.QuarantineDelete, q)); err != nil {
			return o.api.AuditUnavailable()
		}
		return nil
	})
	if err != nil {
		return err
	}
	o.removeCopy(sum)
	return nil
}

// removeCopy deletes the copy of this node after the commit. A missing copy is no fault; another failure leaves a
// file that no row names, which a later delete of the same file or the scrub finds.
func (o *Ops) removeCopy(sum string) {
	blobs := o.api.Blobs()
	d, err := blob.ParseDigest(sum)
	if blobs == nil || err != nil {
		return
	}
	if err := blobs.DeleteQuarantined(d); err != nil && !errors.Is(err, fs.ErrNotExist) {
		o.api.Logger().Error("a deleted file in quarantine is still on the disk", "cause", "file removal")
	}
}

// Download is the content of a file in quarantine: Name is its sha256, the file name of the answer; Write copies
// the content and closes the file, and must be called once.
type Download struct {
	Name  string
	Size  int64
	Write func(w io.Writer) error
}

var errNoCopy = service.NewProblem(service.ProblemNotFound, "this node holds no copy of the file; another node "+
	"may hold one")

// QuarantinedContent opens the copy of this node of a file in quarantine for analysis (getQuarantinedFileContent).
// The content is checked against its name first, and the audit log entry with the caller and the client address is
// written before a byte is sent. No route of the repository port or the user port reaches it.
func (o *Ops) QuarantinedContent(ctx context.Context, who service.APICaller, sum string) (Download, error) {
	if err := o.api.Require(who, scopeQuarantineRead); err != nil {
		return Download{}, err
	}
	q, err := o.find(ctx, sum)
	if err != nil {
		return Download{}, err
	}
	blobs := o.api.Blobs()
	d, err := blob.ParseDigest(sum)
	if blobs == nil || err != nil {
		return Download{}, errNoCopy
	}
	f, err := blobs.ExportQuarantined(ctx, d)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Download{}, errNoCopy
	case errors.Is(err, blob.ErrMismatch):
		return Download{}, o.internal("a file in quarantine does not match its name")
	case err != nil:
		return Download{}, o.internal("a file in quarantine cannot be read")
	}
	if err := o.api.AppendReadAudit(ctx, who, event(audit.QuarantineDownload, q)); err != nil {
		_ = f.Close()
		return Download{}, err
	}
	return Download{Name: sum, Size: f.Size(), Write: func(w io.Writer) error {
		defer func() { _ = f.Close() }()
		_, err := io.Copy(w, f)
		return err
	}}, nil
}

// hashID is the id of a text in a cursor: the text can be longer than a cursor holds.
func hashID(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
