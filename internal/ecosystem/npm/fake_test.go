// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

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

// sum returns the hex SHA-512 and the integrity value of a fake tarball named s.
func sum(s string) (hexSum, integrity string) {
	h := sha512.Sum512([]byte(s))
	return hex.EncodeToString(h[:]), "sha512-" + base64.StdEncoding.EncodeToString(h[:])
}

// ver is one version of a test document.
type ver struct {
	v     string
	time  string // empty: no time entry
	extra map[string]any
	dist  map[string]any // nil: a dist with tarball and sha512 integrity
}

// pkgDoc builds a full document as the registry writes it, with the members of extra at the top level.
func pkgDoc(t *testing.T, name string, tags map[string]string, extra map[string]any, vs ...ver) string {
	t.Helper()
	versions := map[string]any{}
	times := map[string]any{"created": "2020-01-01T00:00:00.000Z", "modified": "2026-12-01T00:00:00.000Z"}
	short := name[strings.LastIndexByte(name, '/')+1:]
	for _, v := range vs {
		dist := v.dist
		if dist == nil {
			_, integrity := sum(name + v.v)
			dist = map[string]any{
				"tarball":   "https://registry.example/" + name + "/-/" + short + "-" + v.v + ".tgz",
				"integrity": integrity,
				"shasum":    "0000000000000000000000000000000000000000",
			}
		}
		obj := map[string]any{"name": name, "version": v.v, "dist": dist, "main": "index.js",
			"_npmUser": map[string]any{"name": "someone"}}
		for k, x := range v.extra {
			obj[k] = x
		}
		versions[v.v] = obj
		if v.time != "" {
			times[v.v] = v.time
		}
	}
	d := map[string]any{"_id": name, "name": name, "dist-tags": tags, "versions": versions, "time": times,
		"readme": "# readme"}
	for k, x := range extra {
		d[k] = x
	}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ee *ecosystem.Error
	if !errors.As(err, &ee) || ee.Code != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}
