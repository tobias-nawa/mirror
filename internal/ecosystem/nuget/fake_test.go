// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// testNormalize and testKey are small versions of policy.NormalizeNuGet and version.NuGetKey, which the layer rules
// keep out of these tests. internal/nuget_policy_test.go runs the adapter with the real rules.
var testID = regexp.MustCompile(`^[A-Za-z0-9_]+([.-][A-Za-z0-9_]+)*$`)

func testNormalize(name string) (string, error) {
	if len(name) > 100 || !testID.MatchString(name) {
		return "", errors.New("not a package ID")
	}
	return strings.ToLower(name), nil
}

var testVersion = regexp.MustCompile(`^([0-9]+)(\.[0-9]+)?(\.[0-9]+)?(\.[0-9]+)?(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

func testKey(v string) (string, error) {
	m := testVersion.FindStringSubmatch(v)
	if m == nil {
		return "", errors.New("not a version")
	}
	parts := []string{m[1], "0", "0"}
	for i := 2; i <= 4; i++ {
		if m[i] == "" {
			continue
		}
		if i == 4 {
			parts = append(parts, "0")
		}
		parts[i-1] = m[i][1:]
	}
	for i := range parts {
		parts[i] = strings.TrimLeft(parts[i], "0")
		if parts[i] == "" {
			parts[i] = "0"
		}
	}
	if len(parts) == 4 && parts[3] == "0" {
		parts = parts[:3]
	}
	return strings.Join(parts, ".") + strings.ToLower(m[5]), nil
}

func newAdapter(t testing.TB) *Adapter {
	t.Helper()
	a, err := New(Options{Normalize: testNormalize, VersionKey: testKey})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// fakeFetcher answers from a map of source to document. A source in errs fails with that error; any other source
// is not found. It records every source and Accept header it was asked for.
type fakeFetcher struct {
	mu       sync.Mutex
	docs     map[string]string
	errs     map[string]error
	readErrs map[string]error // the body of the source fails with this error after its document
	calls    []string
	accepts  []string
}

func newFakeFetcher() *fakeFetcher {
	return &fakeFetcher{docs: map[string]string{}, errs: map[string]error{}, readErrs: map[string]error{}}
}

func (f *fakeFetcher) Get(ctx context.Context, source, accept string) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, source)
	f.accepts = append(f.accepts, accept)
	if err, ok := f.errs[source]; ok {
		return nil, err
	}
	doc, ok := f.docs[source]
	if !ok {
		return nil, fmt.Errorf("fake upstream: 404 for %s: %w", source, ecosystem.ErrNotFound)
	}
	if err, ok := f.readErrs[source]; ok {
		return io.NopCloser(io.MultiReader(strings.NewReader(doc), iotest.ErrReader(err))), nil
	}
	return io.NopCloser(strings.NewReader(doc)), nil
}

func (f *fakeFetcher) asked(source string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == source {
			return true
		}
	}
	return false
}

var errBroken = errors.New("fake upstream: connection reset")

// The upstream of the tests, laid out as nuget.org lays out its own.
const (
	upHive    = "https://api.example/v3/registration5-gz-semver2/"
	upFlat    = "https://api.example/v3-flatcontainer/"
	upCatalog = "https://api.example/v3/catalog0/data/"
	mirrorURL = "https://mirror.example/nuget/main"
)

// serviceDoc is an upstream service index with a registration resource of type typ at hive.
func serviceDoc(typ, hive string) string {
	return `{"version":"3.0.0","resources":[` +
		`{"@id":"https://search.example/query","@type":"SearchQueryService"},` +
		`{"@id":"` + upFlat + `","@type":"PackageBaseAddress/3.0.0"},` +
		`{"@id":"` + hive + `","@type":"` + typ + `"}]}`
}

// nupkg returns the bytes of a fake .nupkg and the SHA-512 of them in base64 and in hex.
func nupkg(id, version string) (data, b64, hexSum string) {
	data = "PK fake nupkg " + id + " " + version
	sum := sha512.Sum512([]byte(data))
	return data, base64.StdEncoding.EncodeToString(sum[:]), hex.EncodeToString(sum[:])
}

// ver is one version of a fake registration. extra members go into its catalog entry; a value of nil removes a
// member.
type ver struct {
	v         string
	published string
	extra     map[string]any
}

func catalogURL(id, version string) string {
	return upCatalog + "2026.12.01.00.00.00/" + strings.ToLower(id) + "." + strings.ToLower(version) + ".json"
}

func contentURL(id, version string) string {
	lid, lv := strings.ToLower(id), strings.ToLower(version)
	return upFlat + lid + "/" + lv + "/" + lid + "." + lv + ".nupkg"
}

// leafObj is a registration leaf in the form nuget.org writes it.
func leafObj(id string, v ver) map[string]any {
	entry := map[string]any{
		"@id":         catalogURL(id, v.v),
		"@type":       "PackageDetails",
		"authors":     "James Newton-King",
		"description": "Json.NET is a popular high-performance JSON framework for .NET",
		"iconUrl":     upFlat + strings.ToLower(id) + "/" + v.v + "/icon",
		"id":          id,
		"language":    "",
		"licenseUrl":  "https://www.nuget.example/packages/" + id + "/" + v.v + "/license",
		"listed":      true,
		"dependencyGroups": []any{map[string]any{
			"@id": catalogURL(id, v.v) + "#dependencygroup/.netstandard2.0", "targetFramework": ".NETStandard2.0",
			"dependencies": []any{map[string]any{"id": "System.Memory", "range": "[4.5.5, )",
				"registration": upHive + "system.memory/index.json"}},
		}},
		"packageContent": contentURL(id, v.v),
		"published":      v.published,
		"tags":           []string{"json"},
		"version":        v.v,
	}
	for k, x := range v.extra {
		if x == nil {
			delete(entry, k)
		} else {
			entry[k] = x
		}
	}
	return map[string]any{
		"@id":            upHive + strings.ToLower(id) + "/" + strings.ToLower(v.v) + ".json",
		"@type":          "Package",
		"catalogEntry":   entry,
		"packageContent": contentURL(id, v.v),
		"registration":   upHive + strings.ToLower(id) + "/index.json",
	}
}

// inlinePage is a page object with its leaves inline. Its bounds are the lowest and the highest version that has
// a key, as the upstream writes them.
func inlinePage(id string, vs ...ver) map[string]any {
	items := make([]any, len(vs))
	lower, upper := "", ""
	for i, v := range vs {
		items[i] = leafObj(id, v)
		k, err := testKey(v.v)
		if err != nil || len(v.v) > maxVersionLen {
			continue
		}
		if lk, _ := testKey(lower); lower == "" || compareKeys(k, lk) < 0 {
			lower = v.v
		}
		if uk, _ := testKey(upper); upper == "" || compareKeys(k, uk) > 0 {
			upper = v.v
		}
	}
	return map[string]any{
		"@id": upHive + strings.ToLower(id) + "/index.json#page/" + lower + "/" + upper, "count": len(vs),
		"items": items, "lower": lower, "upper": upper,
		"parent": upHive + strings.ToLower(id) + "/index.json",
	}
}

// pageURL is the URL of a page document that is not inline.
func pageURL(id, lower, upper string) string {
	return upHive + strings.ToLower(id) + "/page/" + lower + "/" + upper + ".json"
}

// refPage is a page object without its leaves.
func refPage(id, lower, upper string, count int) map[string]any {
	return map[string]any{"@id": pageURL(id, lower, upper), "count": count, "lower": lower, "upper": upper}
}

func indexDoc(t testing.TB, pages ...map[string]any) string {
	t.Helper()
	return marshal(t, map[string]any{"count": len(pages), "items": pages})
}

func marshal(t testing.TB, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// catalogDoc is a catalog leaf of a version with the hash of its fake .nupkg.
func catalogDoc(t testing.TB, id, version, published string, extra map[string]any) string {
	t.Helper()
	_, b64, _ := nupkg(id, version)
	m := map[string]any{
		"@id": catalogURL(id, version), "@type": []string{"PackageDetails", "catalog:Permalink"}, "id": id,
		"version": version, "published": published, "listed": true, "packageHash": b64,
		"packageHashAlgorithm": "SHA512", "packageSize": 2545121, "created": published,
	}
	for k, x := range extra {
		if x == nil {
			delete(m, k)
		} else {
			m[k] = x
		}
	}
	return marshal(t, m)
}

// The versions of the fake Newtonsoft.Json.
var (
	vOld      = ver{v: "12.0.1", published: "2018-11-27T21:09:30.163+00:00"}
	vCurrent  = ver{v: "13.0.3", published: "2023-03-08T07:42:54.647+00:00"}
	vBeta     = ver{v: "14.0.1-beta2", published: "2026-09-21T10:12:19.923+00:00"}
	vUnlisted = ver{v: "13.0.2", published: "1900-01-01T00:00:00+00:00", extra: map[string]any{"listed": false}}
)

// newtonsoft is an upstream with the four versions inline, and the catalog leaves of all of them.
func newtonsoft(t testing.TB) *fakeFetcher {
	f := newFakeFetcher()
	f.docs["index.json"] = serviceDoc("RegistrationsBaseUrl/3.6.0", upHive)
	f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, inlinePage("Newtonsoft.Json", vOld, vUnlisted,
		vCurrent, vBeta))
	for _, v := range []ver{vOld, vCurrent, vBeta} {
		f.docs[catalogURL("Newtonsoft.Json", v.v)] = catalogDoc(t, "Newtonsoft.Json", v.v, v.published, nil)
	}
	f.docs[catalogURL("Newtonsoft.Json", vUnlisted.v)] = catalogDoc(t, "Newtonsoft.Json", vUnlisted.v,
		vUnlisted.published, map[string]any{"listed": false})
	return f
}

func parse(t testing.TB, a *Adapter, path string) ecosystem.Request {
	t.Helper()
	req, err := a.Parse("GET", path, "")
	if err != nil {
		t.Fatalf("Parse(%q): %v", path, err)
	}
	return req
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ee *ecosystem.Error
	if !errors.As(err, &ee) || ee.Code != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}
