// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// maxCatalogBytes bounds a catalog leaf. It lists every file of the package in packageEntries; the leaf of
// Newtonsoft.Json 14.0.1-beta2 had 11524 bytes on 2026-12-18. Starting value.
const maxCatalogBytes = 16 << 20

// sha512Size is the length of a SHA-512 digest (FIPS 180-4).
const sha512Size = 64

var errCatalogLeaf = errors.New("the catalog leaf does not describe the package version of the registration")

// catalogFacts is what mirror reads from a catalog leaf.
type catalogFacts struct {
	hash      string    // the SHA-512 of the .nupkg in lower-case hex; empty when the leaf states none mirror can use
	published time.Time // zero when the leaf states no usable time
}

// readCatalog reads the catalog leaf of the package id, version key
// (https://learn.microsoft.com/nuget/api/catalog-resource#catalog-leaf). It must be a PackageDetails item of that
// ID and version. The hash is packageHash, base64 (RFC 4648, section 4), when packageHashAlgorithm is SHA512;
// nuget.org always uses SHA512 (https://learn.microsoft.com/nuget/api/catalog-resource#package-details-catalog-items).
// For Newtonsoft.Json 14.0.1-beta2 it was the SHA-512 of the .nupkg in the flat container on 2026-12-18, with the
// repository signature of nuget.org in it.
func (a *Adapter) readCatalog(raw []byte, id, key string) (catalogFacts, error) {
	m, ok := object(raw)
	if !ok {
		return catalogFacts{}, errors.New("the catalog leaf is not a JSON object")
	}
	pkg, ok1 := str(m["id"])
	ver, ok2 := str(m["version"])
	k, ok3 := a.key(ver)
	if !ok1 || !ok2 || !ok3 || !a.sameID(pkg, id) || k != key || !packageDetails(m["@type"]) {
		return catalogFacts{}, errCatalogLeaf
	}
	facts := catalogFacts{published: publishTime(m)}
	algo, _ := str(m["packageHashAlgorithm"])
	value, _ := str(m["packageHash"])
	if !strings.EqualFold(algo, "SHA512") || len(value) != base64.StdEncoding.EncodedLen(sha512Size) {
		return facts, nil
	}
	if sum, err := base64.StdEncoding.Strict().DecodeString(value); err == nil && len(sum) == sha512Size {
		facts.hash = hex.EncodeToString(sum)
	}
	return facts, nil
}

// packageDetails reports whether @type, a string or a list of strings, holds "PackageDetails". A PackageDelete
// item describes a deleted package.
func packageDetails(v json.RawMessage) bool {
	if s, ok := str(v); ok {
		return s == "PackageDetails"
	}
	list, _ := array(v)
	for _, item := range list {
		if s, ok := str(item); ok && s == "PackageDetails" {
			return true
		}
	}
	return false
}
