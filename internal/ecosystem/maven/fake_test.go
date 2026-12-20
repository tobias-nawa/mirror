// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// testNormalize checks "<groupId>:<artifactId>" loosely, as policy.NormalizeMaven does. The layer rules keep the
// policy package out of these tests; internal/maven_policy_test.go runs the adapter with the rules of the policy.
func testNormalize(name string) (string, error) {
	g, a, ok := strings.Cut(name, ":")
	if !ok || g == "" || a == "" || strings.ContainsAny(name, " /") || strings.HasPrefix(g, "refused") {
		return "", errors.New("not a Maven name")
	}
	return name, nil
}

// testKey lowercases a version and refuses a snapshot and the version "refused", as version.MavenKey refuses what
// it cannot read.
func testKey(v string) (string, error) {
	if v == "" || v == "refused" || strings.HasSuffix(strings.ToLower(v), "snapshot") {
		return "", errors.New("not a version")
	}
	return strings.ToLower(v), nil
}

// testCompare orders versions by their parts between "." and "-": numbers by value, text by bytes, and a number
// after any text, as Maven orders "r03" before "33.4.0-jre".
func testCompare(a, b string) int {
	split := func(r rune) bool { return r == '.' || r == '-' }
	pa, pb := strings.FieldsFunc(a, split), strings.FieldsFunc(b, split)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		x, y := "0", "0"
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		nx, errX := strconv.Atoi(x)
		ny, errY := strconv.Atoi(y)
		switch {
		case errX == nil && errY == nil:
			if nx != ny {
				return nx - ny
			}
		case errX == nil:
			return 1
		case errY == nil:
			return -1
		case x != y:
			return strings.Compare(x, y)
		}
	}
	return 0
}

func newAdapter(t testing.TB) *Adapter {
	t.Helper()
	a, err := New(Options{Normalize: testNormalize, VersionKey: testKey, Compare: testCompare})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// fakeFetcher answers from a map of source to document and a map of source to Last-Modified time. A source in errs
// fails with that error, for Get and ModTime; any other unknown source is not found. It records every source.
type fakeFetcher struct {
	mu    sync.Mutex
	docs  map[string]string
	times map[string]time.Time
	errs  map[string]error
	gets  []string
	heads []string
}

func newFakeFetcher() *fakeFetcher {
	return &fakeFetcher{docs: map[string]string{}, times: map[string]time.Time{}, errs: map[string]error{}}
}

func (f *fakeFetcher) Get(ctx context.Context, source, accept string) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets = append(f.gets, source)
	if err, ok := f.errs[source]; ok {
		return nil, err
	}
	doc, ok := f.docs[source]
	if !ok {
		return nil, fmt.Errorf("fake upstream: 404 for %s: %w", source, ecosystem.ErrNotFound)
	}
	return io.NopCloser(strings.NewReader(doc)), nil
}

func (f *fakeFetcher) ModTime(ctx context.Context, source string) (time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.heads = append(f.heads, source)
	if err, ok := f.errs[source]; ok {
		return time.Time{}, err
	}
	t, ok := f.times[source]
	if !ok {
		if _, exists := f.docs[source]; exists {
			return time.Time{}, nil
		}
		return time.Time{}, fmt.Errorf("fake upstream: 404 for %s: %w", source, ecosystem.ErrNotFound)
	}
	return t, ctx.Err()
}

// getOnly hides the ModTime method of a fake, as a core without it would.
type getOnly struct{ f *fakeFetcher }

func (g getOnly) Get(ctx context.Context, source, accept string) (io.ReadCloser, error) {
	return g.f.Get(ctx, source, accept)
}

var errBroken = errors.New("fake upstream: connection reset")

// The guava files and times as Maven Central sent them on 2026-12-18, with the version list cut short.
const (
	guavaDir      = "com/google/guava/guava/"
	guavaMetadata = `<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.google.guava</groupId>
  <artifactId>guava</artifactId>
  <versioning>
    <latest>33.8.0-jre</latest>
    <release>33.8.0-jre</release>
    <versions>
      <version>r03</version>
      <version>33.4.0-jre</version>
      <version>33.8.0-android</version>
      <version>33.8.0-jre</version>
    </versions>
    <lastUpdated>20261102180748</lastUpdated>
  </versioning>
</metadata>
`
	guavaJar    = guavaDir + "33.4.0-jre/guava-33.4.0-jre.jar"
	guavaJarSHA = "e0f5f2d4f5c5a2a7c3f0ca0dbb5c9b4ac1f4f6d3"
	jar880      = guavaDir + "33.8.0-jre/guava-33.8.0-jre.jar"
	jar880SHA1  = "4b2a7c5d1d0b2fe0c4a9a4c56b1f43c5e2a9d6aa"
	jar880S512  = "7ac2a63f5d7e3d1b0b5c4b1e2f0f7a0d39f3c2a4fb5e67e0f2c0c5a8b9d8e7f6" +
		"a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4"
	mirrorBase = "https://mirror.example:6477/maven/central"
)

var (
	timeR03    = time.Date(2009, 9, 15, 10, 0, 0, 0, time.UTC)
	time3340   = time.Date(2024, 12, 16, 21, 56, 36, 0, time.UTC)
	time3380   = time.Date(2026, 11, 2, 18, 6, 39, 0, time.UTC)
	guavaTimes = map[string]time.Time{"r03": timeR03, "33.4.0-jre": time3340, "33.8.0-android": time3380,
		"33.8.0-jre": time3380}
)

// guavaFetcher returns a fake upstream with the guava metadata, a POM time for each version, and the jars of
// 33.4.0-jre, with .sha1 and .md5, and 33.8.0-jre, with .sha1 and .sha512.
func guavaFetcher() *fakeFetcher {
	f := newFakeFetcher()
	f.docs[guavaDir+metadataName] = guavaMetadata
	for v, t := range guavaTimes {
		f.times[guavaDir+v+"/guava-"+v+".pom"] = t
	}
	f.docs[guavaJar] = "jar"
	f.times[guavaJar] = time3340
	f.docs[guavaJar+".sha1"] = guavaJarSHA
	f.docs[guavaJar+".md5"] = "550e5cda432fb325dda846211067c31c"
	f.docs[jar880] = "jar"
	f.times[jar880] = time3380
	f.docs[jar880+".sha1"] = jar880SHA1
	f.docs[jar880+".sha512"] = jar880S512
	return f
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ee *ecosystem.Error
	if !errors.As(err, &ee) || ee.Code != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}

func parse(t testing.TB, a *Adapter, path string) ecosystem.Request {
	t.Helper()
	req, err := a.Parse("GET", path, "")
	if err != nil {
		t.Fatalf("Parse(%q): %v", path, err)
	}
	return req
}
