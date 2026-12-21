// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package storage holds the reads of the storage of a node and the operations on its quarantine for the admin API:
// the use of the volume and the cache, the blobs and the files of mirrors that use them, and the files in quarantine
// with their download and their deletion (docs/concepts/09-storage-and-cache.md; docs/screens/quarantine-queue.md).
// Blobs and the files under quarantine/ are node state: the answers name the node, and a file this node holds no
// copy of has none to download. They run in the frame of internal/service.
package storage

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The scopes of docs/concepts/05-roles-and-auth.md.
const (
	scopeStatus          = "status.read"
	scopeCacheWrite      = "cache.write"
	scopeQuarantineRead  = "quarantine.read"
	scopeQuarantineWrite = "quarantine.write"
)

// The query parameters of the operations.
var (
	BlobParams       = []string{"mirror", "package", "pinned", "sort", "limit", "cursor"}
	BlobUseParams    = []string{"limit", "cursor"}
	QuarantineParams = []string{"mirror", "package", "cause", "sort", "limit", "cursor"}
)

// Ops are the reads of storage and the operations on quarantine.
type Ops struct {
	api *service.API
}

// New returns the operations on the API part of the core.
func New(api *service.API) *Ops { return &Ops{api: api} }

// shaPattern is the Sha256 of api/openapi.yaml.
var shaPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// timeText is a time as the API writes it, RFC 3339 in UTC; "" for the zero time, which omitempty leaves out.
func timeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// StorageView is the storage of this node (Storage of api/openapi.yaml).
type StorageView struct {
	Node             string          `json:"node"`
	Volume           VolumeView      `json:"volume"`
	Cache            CacheView       `json:"cache"`
	Mirrors          []MirrorUseView `json:"mirrors"`
	MirrorsTruncated bool            `json:"mirrors_truncated,omitempty"`
	Quarantine       QuarantineUse   `json:"quarantine"`
	Scrub            ScrubView       `json:"scrub"`
}

// VolumeView is the file system of the storage folder.
type VolumeView struct {
	SizeBytes   int64  `json:"size_bytes"`
	FreeBytes   int64  `json:"free_bytes"`
	MinFreeDisk string `json:"min_free_disk"`
}

// CacheView is the use of the whole cache (CacheUse).
type CacheView struct {
	UsedBytes   int64  `json:"used_bytes"`
	Blobs       int64  `json:"blobs"`
	MaxSize     string `json:"max_size"`
	PinnedBytes int64  `json:"pinned_bytes"`
}

// MirrorUseView is the use of the cache by one mirror (MirrorCacheUse).
type MirrorUseView struct {
	Mirror      string `json:"mirror"`
	Mode        string `json:"mode"`
	UsedBytes   int64  `json:"used_bytes"`
	Blobs       int64  `json:"blobs"`
	MaxSize     string `json:"max_size,omitempty"`
	PinnedBytes int64  `json:"pinned_bytes"`
}

// QuarantineUse is what quarantine/ of this node holds.
type QuarantineUse struct {
	Files int64 `json:"files"`
	Bytes int64 `json:"bytes"`
}

// ScrubView is the scrub of this node. The progress of a pass is not stored yet, so its fields are absent.
type ScrubView struct {
	Interval string `json:"interval"`
	Rate     string `json:"rate"`
}

// maxMirrors is the maxItems of Storage.mirrors.
const maxMirrors = 500

// GetStorage returns the use of the volume, the cache, and quarantine of this node (getStorage).
func (o *Ops) GetStorage(ctx context.Context, who service.APICaller) (StorageView, error) {
	if err := o.api.Require(who, scopeStatus, scopeCacheWrite); err != nil {
		return StorageView{}, err
	}
	s := o.api.Settings()
	out := StorageView{Node: o.api.NodeID(), Mirrors: []MirrorUseView{}}
	blobs := o.api.Blobs()
	if blobs == nil {
		return StorageView{}, o.internal("the storage folder is not open")
	}
	vol, err := blobs.Volume()
	if err != nil {
		return StorageView{}, o.internal("the size of the storage volume cannot be read")
	}
	out.Volume = VolumeView{SizeBytes: max(vol.Size, 0), FreeBytes: max(vol.Free, 0),
		MinFreeDisk: percentText(s.Cache.MinFreeDisk, 10)}
	all, per, q, err := o.api.Store().CacheUses(ctx)
	if err != nil {
		return StorageView{}, o.api.ReadFailed("the use of the cache", err)
	}
	out.Cache = CacheView{UsedBytes: all.Bytes, Blobs: all.Blobs, MaxSize: sizeText(s.Cache.MaxSize),
		PinnedBytes: all.PinnedBytes}
	out.Quarantine = QuarantineUse{Files: q.Files, Bytes: q.Bytes}
	out.Scrub = ScrubView{Interval: durationText(s.Cache.ScrubInterval), Rate: sizeText(s.Cache.ScrubRate)}
	out.Mirrors, out.MirrorsTruncated = mirrorUses(s, per)
	return out, nil
}

// internal logs a fixed text and returns the internal problem.
func (o *Ops) internal(what string) error {
	o.api.Logger().Error("an API read of storage failed", "cause", what)
	return service.NewProblem(service.ProblemInternal, "mirror cannot read its storage now; the log of the node "+
		"has the details")
}

// mirrorUses returns the use of every mirror of the config, most bytes first, at most maxMirrors. A mirror that the
// config no longer holds has no mode and is left out.
func mirrorUses(s *config.Settings, per []store.CacheUse) ([]MirrorUseView, bool) {
	used := make(map[string]store.CacheUse, len(per))
	for _, u := range per {
		used[u.Mirror] = u
	}
	out := make([]MirrorUseView, 0, len(s.Mirrors))
	for name, mc := range s.Mirrors {
		if mc == nil {
			continue
		}
		u := used[name]
		mode, maxSize := cacheOf(s, mc)
		out = append(out, MirrorUseView{Mirror: name, Mode: mode, UsedBytes: u.Bytes, Blobs: u.Blobs,
			MaxSize: maxSize, PinnedBytes: u.PinnedBytes})
	}
	slices.SortFunc(out, func(a, b MirrorUseView) int {
		if a.UsedBytes != b.UsedBytes {
			if a.UsedBytes > b.UsedBytes {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Mirror, b.Mirror)
	})
	if len(out) > maxMirrors {
		return out[:maxMirrors], true
	}
	return out, false
}

// cacheOf returns the cache mode and the size limit of a mirror: its own, else that of its package type, else the
// global one (docs/concepts/07-configuration.md, "Which value wins").
func cacheOf(s *config.Settings, mc *config.Mirror) (string, string) {
	levels := []config.Cache{mc.Cache}
	if ts := s.Types[mc.Type]; ts != nil {
		levels = append(levels, ts.Cache)
	}
	levels = append(levels, s.Cache)
	mode, maxSize := "on", ""
	for i := len(levels) - 1; i >= 0; i-- {
		if levels[i].Mode != "" {
			mode = levels[i].Mode
		}
		if levels[i].MaxSize != nil {
			maxSize = levels[i].MaxSize.String()
		}
	}
	return mode, maxSize
}

func sizeText(z *config.Size) string {
	if z == nil {
		return ""
	}
	return z.String()
}

func durationText(d *time.Duration) string {
	if d == nil {
		return ""
	}
	return config.FormatDuration(*d)
}

func percentText(p *config.Percent, def int) string {
	v := def
	if p != nil {
		v = int(*p)
	}
	return strconv.Itoa(v) + "%"
}

// BlobView is a blob of this node (Blob of api/openapi.yaml).
type BlobView struct {
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	StoredAt string `json:"stored_at,omitempty"`
	Uses     int64  `json:"uses"`
	Pinned   bool   `json:"pinned"`
}

func blobView(b store.Blob) BlobView {
	return BlobView{SHA256: b.SHA256, Size: b.Size, StoredAt: timeText(b.StoredAt), Uses: b.Uses, Pinned: b.Pinned}
}

// ListBlobs returns one page of the blobs that are present on this node (listBlobs). The database pages the list:
// a node holds more blobs than one call reads.
func (o *Ops) ListBlobs(ctx context.Context, who service.APICaller, q service.Query) (service.Page[BlobView],
	error) {
	if err := o.api.Require(who, scopeStatus, scopeCacheWrite); err != nil {
		return service.Page[BlobView]{}, err
	}
	bq, binding, err := blobQuery(q)
	if err != nil {
		return service.Page[BlobView]{}, err
	}
	page, err := q.Page(service.MaxPageSize, binding)
	if err != nil {
		return service.Page[BlobView]{}, err
	}
	if key, id, ok := page.Position(); ok {
		n, perr := strconv.ParseInt(key, 10, 64)
		if perr != nil || n < 0 || !shaPattern.MatchString(id) {
			return service.Page[BlobView]{}, errCursor
		}
		bq.AfterKey, bq.AfterID = n, id
	}
	bq.Limit = page.Limit + 1
	rows, err := o.api.Store().Blobs(ctx, bq)
	if err != nil {
		return service.Page[BlobView]{}, o.api.ReadFailed("the blobs", err)
	}
	out := service.Page[BlobView]{Items: make([]BlobView, 0, min(len(rows), page.Limit))}
	for _, b := range rows[:min(len(rows), page.Limit)] {
		out.Items = append(out.Items, blobView(b))
	}
	if len(rows) > page.Limit {
		last := rows[page.Limit-1]
		key := last.Size
		if bq.ByServed {
			key = servedKey(last)
		}
		out.Next = page.Cursor(service.SortKeyNumber(key), last.SHA256)
	}
	return out, nil
}

// servedKey is the sort value of the last serve as the store compares it: microseconds, 0 for never.
func servedKey(b store.Blob) int64 {
	if b.LastServed.IsZero() {
		return 0
	}
	return b.LastServed.UnixMicro()
}

// blobQuery reads the filters and the sort of listBlobs, and the binding of its cursor.
func blobQuery(q service.Query) (store.BlobQuery, string, error) {
	var bq store.BlobQuery
	var err error
	if bq.Mirror, err = q.Text("mirror", 63, service.MirrorNamePattern); err != nil {
		return bq, "", err
	}
	if bq.Package, err = q.Text("package", service.MaxNameFilter, nil); err != nil {
		return bq, "", err
	}
	pinned, set, err := q.Bool("pinned")
	if err != nil {
		return bq, "", err
	}
	if set {
		bq.Pinned = &pinned
	}
	sort, err := q.Enum("sort", "-size", "size", "-size", "last_served_at", "-last_served_at")
	if err != nil {
		return bq, "", err
	}
	field, desc := service.SortOf(sort)
	bq.ByServed, bq.Desc = field == "last_served_at", desc
	pin := ""
	if set {
		pin = strconv.FormatBool(pinned)
	}
	return bq, strings.Join([]string{"blobs", bq.Mirror, bq.Package, pin, sort}, "|"), nil
}

// BlobUseView is a file of a mirror that uses a blob (BlobUse of api/openapi.yaml).
type BlobUseView struct {
	Mirror     string `json:"mirror"`
	Package    string `json:"package"`
	Version    string `json:"version"`
	File       string `json:"file"`
	Pinned     bool   `json:"pinned"`
	LastServed string `json:"last_served_at,omitempty"`
}

var errNoBlob = service.NewProblem(service.ProblemNotFound, "this node holds no blob with this sha256; list the "+
	"blobs for their names")

// ListBlobUses returns one page of the files of mirrors that use the blob (listBlobUses).
func (o *Ops) ListBlobUses(ctx context.Context, who service.APICaller, sha256 string, q service.Query) (
	service.Page[BlobUseView], error) {
	if err := o.api.Require(who, scopeStatus, scopeCacheWrite); err != nil {
		return service.Page[BlobUseView]{}, err
	}
	if !shaPattern.MatchString(sha256) {
		return service.Page[BlobUseView]{}, errNoBlob
	}
	page, err := q.Page(service.MaxPageSize, "blob-uses|"+sha256)
	if err != nil {
		return service.Page[BlobUseView]{}, err
	}
	bq := store.BlobUseQuery{SHA256: sha256, Limit: page.Limit + 1}
	if key, id, ok := page.Position(); ok {
		n, perr := strconv.ParseInt(id, 10, 64)
		if perr != nil || n < 1 || !service.MirrorNamePattern.MatchString(key) {
			return service.Page[BlobUseView]{}, errCursor
		}
		bq.AfterMirror, bq.AfterID = key, n
	}
	st := o.api.Store()
	if _, err := st.BlobOf(ctx, sha256); err != nil {
		return service.Page[BlobUseView]{}, o.readFailed("the blob", errNoBlob, err)
	}
	uses, err := st.BlobUses(ctx, bq)
	if err != nil {
		return service.Page[BlobUseView]{}, o.api.ReadFailed("the uses of the blob", err)
	}
	out := service.Page[BlobUseView]{Items: make([]BlobUseView, 0, min(len(uses), page.Limit))}
	for _, u := range uses[:min(len(uses), page.Limit)] {
		v := BlobUseView{Mirror: u.Mirror, Package: u.Package, Version: u.Version, File: u.File, Pinned: u.Pinned}
		if u.LastServed.UnixMicro() != 0 {
			v.LastServed = timeText(u.LastServed)
		}
		out.Items = append(out.Items, v)
	}
	if len(uses) > page.Limit {
		last := uses[page.Limit-1]
		out.Next = page.Cursor(last.Mirror, strconv.FormatInt(last.ID, 10))
	}
	return out, nil
}

var errCursor = service.Invalid("cursor", "the cursor is not a next_cursor of this list; start again without a "+
	"cursor")
