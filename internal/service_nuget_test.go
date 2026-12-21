// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// nugetWorld is a NuGet V3 feed with the registration, the flat container, and the catalog on one host, laid out
// as nuget.org lays them out.
type nugetWorld struct{ t *testing.T }

func (w nugetWorld) adapter(*fakeUpstream) ecosystem.Adapter { return newNuGet(w.t) }
func (nugetWorld) pkg(short string) string                   { return short }
func (nugetWorld) version(v string) string                   { return v }
func (nugetWorld) meta(pkg string) string                    { return "flat/" + pkg + "/index.json" }

func (nugetWorld) content(pkg, version, seed string) []byte {
	return []byte("PK nupkg " + pkg + " " + version + " " + seed)
}

func (nugetWorld) file(pkg, version string) string {
	return "flat/" + pkg + "/" + version + "/" + pkg + "." + version + ".nupkg"
}

func (nugetWorld) source(pkg, version string) string {
	return "/v3-flatcontainer/" + pkg + "/" + version + "/" + pkg + "." + version + ".nupkg"
}

func (w nugetWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	reg := u.URL + "/v3/registration/"
	items := make([]any, 0, len(rs))
	for _, r := range rs {
		published := r.published.UTC().Format("2006-01-02T15:04:05.000+00:00")
		catalog := u.URL + "/v3/catalog/" + pkg + "." + r.version + ".json"
		items = append(items, map[string]any{
			"@id": reg + pkg + "/" + r.version + ".json", "@type": "Package",
			"catalogEntry": map[string]any{"@id": catalog, "@type": "PackageDetails", "id": pkg,
				"version": r.version, "listed": true, "published": published,
				"packageContent": u.URL + w.source(pkg, r.version)},
			"packageContent": u.URL + w.source(pkg, r.version),
		})
		u.set(strings.TrimPrefix(catalog, u.URL), mustJSON(map[string]any{
			"@id": catalog, "@type": "PackageDetails", "id": pkg, "version": r.version, "listed": true,
			"published":            published,
			"packageHash":          base64.StdEncoding.EncodeToString(sha512Sum(r.content)),
			"packageHashAlgorithm": "SHA512", "packageSize": len(r.content),
		}), time.Time{})
		u.set(w.source(pkg, r.version), r.content, time.Time{})
	}
	first, last := rs[0].version, rs[len(rs)-1].version
	u.set("/v3/registration/"+pkg+"/index.json", mustJSON(map[string]any{"count": 1, "items": []any{
		map[string]any{"@id": reg + pkg + "/index.json#page/" + first + "/" + last, "count": len(items),
			"items": items, "lower": first, "upper": last},
	}}), time.Time{})
	u.set("/index.json", mustJSON(map[string]any{"version": "3.0.0", "resources": []any{
		map[string]string{"@id": reg, "@type": "RegistrationsBaseUrl/3.6.0"},
		map[string]string{"@id": u.URL + "/v3-flatcontainer/", "@type": "PackageBaseAddress/3.0.0"},
	}}), time.Time{})
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func TestServiceWithNuGet(t *testing.T) {
	t.Parallel()
	runScenarios(t, "nuget", nugetWorld{t}, "corp")
}
