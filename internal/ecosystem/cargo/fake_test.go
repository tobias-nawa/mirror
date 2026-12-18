// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// testNormalize folds the case and "_" to "-", as policy.NormalizeCargo does. The layer rules keep the policy
// package out of these tests; internal/cargo_policy_test.go runs the adapter with the rule of the policy.
func testNormalize(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, " /.") {
		return "", errors.New("not a crate name")
	}
	return strings.ToLower(strings.ReplaceAll(name, "_", "-")), nil
}

// testSemVer is the pattern semver.org suggests (https://semver.org/#is-there-a-suggested-regular-expression-regex-
// to-check-a-semver-string). testKey drops the build metadata, as version.SemVerKey does, which the core passes.
var testSemVer = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
	`(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?` +
	`(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)

func testKey(v string) (string, error) {
	if !testSemVer.MatchString(v) {
		return "", errors.New("not a SemVer version")
	}
	key, _, _ := strings.Cut(v, "+")
	return key, nil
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

// Lines of the index file of itoa as index.crates.io sent them on 2026-12-18.
const (
	itoa048 = `{"name":"itoa","vers":"0.4.8","deps":[],"cksum":"b71991ff56294aa922b450139ee08b3bfc70982c6b2c7562771375` +
		`cf73542dd4","features":{"default":["std"],"i128":[],"std":[]},"yanked":false,"pubtime":"2021-08-22T05:23:32Z"}`
	itoa100 = `{"name":"itoa","vers":"1.0.0","deps":[],"cksum":"d2f3e61cf687687b30c9e6ddf0fc36cf15f035e66d491e6da968fa` +
		`49ffa9a378","features":{},"yanked":false,"rust_version":"1.36","pubtime":"2021-12-12T18:42:10Z"}`
	itoa1019 = `{"name":"itoa","vers":"1.0.19","deps":[{"name":"criterion","req":"^0.8","features":[],"optional":false,` +
		`"default_features":false,"target":"cfg(not(miri))","kind":"dev"},{"name":"no-panic","req":"^0.1",` +
		`"features":[],"optional":true,"default_features":true,"target":null,"kind":"normal"}],"cksum":"3bd1574e617` +
		`a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4","features":{},"yanked":false,"rust_version":"1.68",` +
		`"pubtime":"2026-11-09T01:42:29Z"}`
	sum048  = "b71991ff56294aa922b450139ee08b3bfc70982c6b2c7562771375cf73542dd4"
	sum100  = "d2f3e61cf687687b30c9e6ddf0fc36cf15f035e66d491e6da968fa49ffa9a378"
	sum1019 = "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4"
	// crates.io is the config.json of index.crates.io on 2026-12-18.
	cratesConfig = "{\n  \"dl\": \"https://static.crates.io/crates\",\n  \"api\": \"https://crates.io\"\n}\n"
	itoaIndex    = itoa048 + "\n" + itoa100 + "\n" + itoa1019 + "\n"
	staticURL    = "https://static.crates.io/crates/itoa/"
	mirrorBase   = "https://mirror.example:6477/cargo/main"
)

// fetcherWith returns a fake upstream with the config.json of crates.io and the index files.
func fetcherWith(files map[string]string) *fakeFetcher {
	f := newFakeFetcher()
	f.docs[configPath] = cratesConfig
	for k, v := range files {
		f.docs[k] = v
	}
	return f
}

// mk builds one JSON object from pairs of a key and a raw JSON value.
func mk(fields ...string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i+1 < len(fields); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + fields[i] + `":` + fields[i+1])
	}
	b.WriteByte('}')
	return b.String()
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ee *ecosystem.Error
	if !errors.As(err, &ee) || ee.Code != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}
