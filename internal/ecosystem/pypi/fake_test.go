// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// separators and testNormalize are the reference implementation of the specification
// (https://packaging.python.org/en/latest/specifications/name-normalization/), with the refusal of characters a
// name cannot hold. The core passes the normalizer of the policy package, which the layer rules keep out of
// these tests.
var separators = regexp.MustCompile(`[-_.]+`)

func testNormalize(name string) (string, error) {
	for _, c := range name {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '.') {
			return "", errors.New("not a project name")
		}
	}
	return strings.ToLower(separators.ReplaceAllString(name, "-")), nil
}

// testVersion is the part of PEP 440 these tests need: an optional "v" and epoch, a release, and a suffix of
// lower-case letters, digits, ".", and "+". testNormal writes it in lower case without the "v"; testKey also drops
// the trailing zeros of the release (https://peps.python.org/pep-0440/#version-matching). The full rules are
// version.PEP440Normal and version.PEP440Key, which internal/pypi_policy_test.go passes to the adapter.
var testVersion = regexp.MustCompile(`^v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)([a-z0-9.+]*)$`)

func testKey(v string) (string, error) { return testForm(v, true) }

func testNormal(v string) (string, error) { return testForm(v, false) }

func testForm(v string, dropZeros bool) (string, error) {
	m := testVersion.FindStringSubmatch(strings.ToLower(v))
	if m == nil {
		return "", errors.New("not a version")
	}
	release := m[2]
	for dropZeros && strings.HasSuffix(release, ".0") {
		release = strings.TrimSuffix(release, ".0")
	}
	if m[1] != "" {
		release = m[1] + "!" + release
	}
	return release + m[3], nil
}

func newAdapter(t testing.TB) *Adapter {
	t.Helper()
	a, err := New(Options{Normalize: testNormalize, VersionKey: testKey, VersionNormal: testNormal})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// fakeFetcher answers from a map of source to document. A source in errs fails with that error; any other source
// is not found. It records every source and Accept header it was asked for.
type fakeFetcher struct {
	mu      sync.Mutex
	docs    map[string]string
	errs    map[string]error
	calls   []string
	accepts []string
}

func newFakeFetcher() *fakeFetcher {
	return &fakeFetcher{docs: map[string]string{}, errs: map[string]error{}}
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
	return io.NopCloser(strings.NewReader(doc)), nil
}

var errBroken = errors.New("fake upstream: connection reset")

// Hashes of real files on pypi.org, as the JSON page of requests stated them on 2026-12-18.
const (
	whlHash  = "2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0"
	metaHash = "8c384ba3e979480faae2859d3c5e6c1276dd2c3616e322e124d52c8cfc556f27"
	sdistSum = "f288924cae4e29463698d6d60bc6a4da69c89185ad1e0bcc4104f584e960b9ed"
	oldSum   = "813202ace4d9301a3c00740c700e012fb9f3f8c73ddcfe02ab558a8df6f175fd"
	filesURL = "https://files.pythonhosted.org/packages/a0/f4/"
)

// entry is one file entry of an upstream page, as a JSON object.
type entry map[string]any

// fileEntry returns an entry in the form pypi.org writes it.
func fileEntry(filename, sha, uploaded string) entry {
	e := entry{
		"filename":        filename,
		"url":             filesURL + filename,
		"hashes":          map[string]any{"sha256": sha},
		"requires-python": ">=3.10",
		"size":            73075,
		"upload-time":     uploaded,
		"yanked":          false,
		"core-metadata":   false,
		"provenance":      nil,
	}
	return e
}

// with returns a copy of e with key set to value, or removed when value is the string "<absent>".
func (e entry) with(key string, value any) entry {
	out := entry{}
	for k, v := range e {
		out[k] = v
	}
	if value == "<absent>" {
		delete(out, key)
	} else {
		out[key] = value
	}
	return out
}

// pageDoc returns an upstream project page with the entries.
func pageDoc(t testing.TB, name string, entries ...entry) string {
	t.Helper()
	files := make([]any, len(entries))
	for i, e := range entries {
		files[i] = e
	}
	data, err := json.Marshal(map[string]any{
		"meta":     map[string]any{"api-version": "1.4", "_last-serial": 37059094},
		"name":     name,
		"files":    files,
		"versions": []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// requestsPage is a cut of the page of requests: an old sdist, a wheel with core metadata, a yanked sdist.
func requestsPage(t testing.TB) string {
	return pageDoc(t, "requests",
		fileEntry("requests-0.2.0.tar.gz", oldSum, "2011-02-14T08:49:42.641660Z").
			with("requires-python", nil).with("size", 5533),
		fileEntry("requests-2.34.2-py3-none-any.whl", whlHash, "2026-05-14T19:25:26.443000Z").
			with("core-metadata", map[string]any{"sha256": metaHash}),
		fileEntry("requests-2.34.2.tar.gz", sdistSum, "2026-05-14T19:25:27.735762Z").
			with("yanked", "Yanked due to a bug").with("size", 142856),
	)
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ee *ecosystem.Error
	if !errors.As(err, &ee) || ee.Code != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}
