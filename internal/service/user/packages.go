// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package user

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/packages"
)

// The types of the reads of packages and versions.
type (
	PackageView   = packages.PackageView
	PackagePage   = service.Page[packages.PackageView]
	VersionView   = packages.VersionView
	VersionPage   = service.Page[packages.VersionView]
	VersionDetail = packages.VersionDetail
	DecisionView  = packages.DecisionView
	FileView      = packages.FileView
	HashView      = packages.HashView
	VersionRef    = packages.VersionRef
	VersionCheck  = packages.VersionCheck
)

// The query parameters of the reads of packages and versions.
var (
	PackageListParams = packages.PackageListParams
	PackageParams     = packages.PackageParams
	VersionListParams = packages.VersionListParams
	VersionParams     = packages.VersionParams
)

// ListPackages returns one page of the packages of a mirror (listPackages).
func (o *Ops) ListPackages(ctx context.Context, who Caller, mirror string, q Query) (PackagePage, error) {
	return o.pk.ListPackages(ctx, who, mirror, q)
}

// GetPackage returns one package of a mirror (getPackage).
func (o *Ops) GetPackage(ctx context.Context, who Caller, mirror string, q Query) (PackageView, error) {
	return o.pk.GetPackage(ctx, who, mirror, q)
}

// ListVersions returns one page of the versions of a package (listVersions).
func (o *Ops) ListVersions(ctx context.Context, who Caller, mirror string, q Query) (VersionPage, error) {
	return o.pk.ListVersions(ctx, who, mirror, q)
}

// GetVersion returns one version with its files (getVersion).
func (o *Ops) GetVersion(ctx context.Context, who Caller, mirror string, q Query) (VersionDetail, error) {
	return o.pk.GetVersion(ctx, who, mirror, q)
}

// CheckVersions decides many versions at once (checkVersions); body decodes them after the check of the scope.
func (o *Ops) CheckVersions(ctx context.Context, who Caller, mirror string, body func(*[]VersionRef) error) (
	[]VersionCheck, error) {
	return o.pk.CheckVersions(ctx, who, mirror, body)
}
