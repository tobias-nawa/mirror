// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userapi

import (
	"context"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// mirrorPath is the path of one mirror; its packages and versions are below it.
const mirrorPath = "/api/v1/mirrors/{mirror}"

// packageDTO is the schema Package.
type packageDTO struct {
	Mirror            string `json:"mirror"`
	Type              string `json:"type"`
	Name              string `json:"name"`
	PrivateNamespace  bool   `json:"private_namespace"`
	MetadataFetchedAt string `json:"metadata_fetched_at,omitempty"`
	NewestServed      string `json:"newest_served,omitempty"`
}

func packageOf(v user.PackageView) packageDTO {
	return packageDTO{Mirror: v.Mirror, Type: v.Type, Name: v.Name, PrivateNamespace: v.PrivateNamespace,
		MetadataFetchedAt: apihttp.TimeText(v.MetadataFetched), NewestServed: v.NewestServed}
}

// pageDTO is a page of a list: PackagePage, VersionPage.
type pageDTO[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next_cursor,omitempty"`
}

func (a *api) listPackages(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListPackages(ctx, c.who, c.r.PathValue("mirror"), c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	out := pageDTO[packageDTO]{Items: make([]packageDTO, 0, len(p.Items)), Next: p.Next}
	for _, v := range p.Items {
		out.Items = append(out.Items, packageOf(v))
	}
	return apihttp.Answer{Status: http.StatusOK, Body: out}, nil
}

func (a *api) getPackage(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.GetPackage(ctx, c.who, c.r.PathValue("mirror"), c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: packageOf(v)}, nil
}

// decisionDTO is the schema Decision.
type decisionDTO struct {
	Result     string `json:"result"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	Until      string `json:"until,omitempty"`
	DryRunCode string `json:"dry_run_code,omitempty"`
	DecidedAt  string `json:"decided_at"`
}

func decisionOf(d user.DecisionView) *decisionDTO {
	out := &decisionDTO{Result: "block", Code: d.Code, Message: d.Message, Until: apihttp.TimeText(d.Until),
		DryRunCode: d.DryRunCode, DecidedAt: apihttp.TimeText(d.DecidedAt)}
	if d.Serve {
		out.Result = "serve"
	}
	return out
}

// versionSummaryDTO is the schema VersionSummary.
type versionSummaryDTO struct {
	Version   string       `json:"version"`
	Published string       `json:"published,omitempty"`
	Decision  *decisionDTO `json:"decision"`
}

func (a *api) listVersions(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListVersions(ctx, c.who, c.r.PathValue("mirror"), c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	out := pageDTO[versionSummaryDTO]{Items: make([]versionSummaryDTO, 0, len(p.Items)), Next: p.Next}
	for _, v := range p.Items {
		out.Items = append(out.Items, versionSummaryDTO{Version: v.Version,
			Published: apihttp.TimeText(v.Published), Decision: decisionOf(v.Decision)})
	}
	return apihttp.Answer{Status: http.StatusOK, Body: out}, nil
}

// versionDTO is the schema Version.
type versionDTO struct {
	Mirror         string        `json:"mirror"`
	Type           string        `json:"type"`
	Package        string        `json:"package"`
	Version        string        `json:"version"`
	Published      string        `json:"published,omitempty"`
	Decision       *decisionDTO  `json:"decision"`
	Files          []fileDTO     `json:"files"`
	FilesTruncated bool          `json:"files_truncated,omitempty"`
	Feed           feedDTO       `json:"feed"`
	Exemption      *exemptionRef `json:"exemption,omitempty"`
}

// fileDTO is the schema File.
type fileDTO struct {
	Path        string    `json:"path"`
	Size        *int64    `json:"size,omitempty"`
	Published   string    `json:"published,omitempty"`
	Hashes      []hashDTO `json:"hashes"`
	HashRecord  string    `json:"hash_record,omitempty"`
	Cached      bool      `json:"cached"`
	Quarantined bool      `json:"quarantined"`
}

type hashDTO struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// feedDTO is the schema FeedResult.
type feedDTO struct {
	Listed  bool     `json:"listed"`
	Entries []string `json:"entries,omitempty"`
	ReadAt  string   `json:"read_at,omitempty"`
}

// exemptionRef is the schema ExemptionRef.
type exemptionRef struct {
	ID      string `json:"id"`
	Expires string `json:"expires"`
}

func (a *api) getVersion(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.GetVersion(ctx, c.who, c.r.PathValue("mirror"), c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	out := versionDTO{Mirror: v.Mirror, Type: v.Type, Package: v.Package, Version: v.Version,
		Published: apihttp.TimeText(v.Published), Decision: decisionOf(v.Decision), Files: []fileDTO{},
		FilesTruncated: v.FilesTruncated, Feed: feedDTO{Listed: v.Feed.Listed, Entries: v.Feed.Entries,
			ReadAt: apihttp.TimeText(v.Feed.ReadAt)}}
	for _, f := range v.Files {
		out.Files = append(out.Files, fileOf(f))
	}
	if v.ExemptionID != "" {
		out.Exemption = &exemptionRef{ID: v.ExemptionID, Expires: apihttp.TimeText(v.ExemptionExpires)}
	}
	return apihttp.Answer{Status: http.StatusOK, Body: out}, nil
}

func fileOf(f user.FileView) fileDTO {
	d := fileDTO{Path: f.Path, Published: apihttp.TimeText(f.Published), Hashes: []hashDTO{},
		HashRecord: f.HashRecord, Cached: f.Cached, Quarantined: f.Quarantined}
	if f.HasSize {
		size := f.Size
		d.Size = &size
	}
	for _, h := range f.Hashes {
		d.Hashes = append(d.Hashes, hashDTO{Algorithm: h.Algorithm, Value: h.Value})
	}
	return d
}

// checkBody is the schema VersionCheckRequest.
type checkBody struct {
	Items []versionRefDTO `json:"items"`
}

// versionRefDTO is the schema VersionRef. Its fields are those of user.VersionRef, in the same order.
type versionRefDTO struct {
	Package string `json:"package"`
	Version string `json:"version"`
}

// versionCheckDTO is the schema VersionCheck.
type versionCheckDTO struct {
	Package   string       `json:"package"`
	Version   string       `json:"version"`
	Found     bool         `json:"found"`
	Published string       `json:"published,omitempty"`
	Decision  *decisionDTO `json:"decision,omitempty"`
}

func (a *api) checkVersions(ctx context.Context, c call) (apihttp.Answer, error) {
	got, err := a.core.CheckVersions(ctx, c.who, c.r.PathValue("mirror"), func(dst *[]user.VersionRef) error {
		var b checkBody
		if err := apihttp.ReadJSON(c.r, &b); err != nil {
			return err
		}
		for _, it := range b.Items {
			*dst = append(*dst, user.VersionRef(it))
		}
		return nil
	})
	if err != nil {
		return apihttp.Answer{}, err
	}
	out := struct {
		Items []versionCheckDTO `json:"items"`
	}{Items: make([]versionCheckDTO, 0, len(got))}
	for _, v := range got {
		d := versionCheckDTO{Package: v.Package, Version: v.Version, Found: v.Found}
		if v.Found {
			d.Published, d.Decision = apihttp.TimeText(v.Published), decisionOf(v.Decision)
		}
		out.Items = append(out.Items, d)
	}
	return apihttp.Answer{Status: http.StatusOK, Body: out}, nil
}
