// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// fakeFetcher answers from a map of source to document. A source in errs fails with that error; any other source
// is not found. It records every source it was asked for.
type fakeFetcher struct {
	mu    sync.Mutex
	docs  map[string]string
	errs  map[string]error
	calls []string
}

func newFakeFetcher() *fakeFetcher {
	return &fakeFetcher{docs: map[string]string{}, errs: map[string]error{}}
}

func (f *fakeFetcher) Get(ctx context.Context, source, accept string) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, source)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err, ok := f.errs[source]; ok {
		return nil, err
	}
	doc, ok := f.docs[source]
	if !ok {
		return nil, fmt.Errorf("fake upstream: 404 for %s: %w", source, ecosystem.ErrNotFound)
	}
	return io.NopCloser(strings.NewReader(doc)), nil
}

func (f *fakeFetcher) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// infoDoc returns a .info document as proxy.golang.org writes it.
func infoDoc(version, time string) string {
	return `{"Version":"` + version + `","Time":"` + time + `","Origin":{"VCS":"git","URL":"https://example.com/m"}}`
}

// fakeSums answers Lookup from a map of "module@version" to record.
type fakeSums struct {
	records map[string]string
	err     error
}

func (s fakeSums) Lookup(ctx context.Context, module, version string) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	rec, ok := s.records[module+"@"+version]
	if !ok {
		return nil, fmt.Errorf("fake sumdb: no record: %w", ecosystem.ErrNotFound)
	}
	return []byte(rec), nil
}

var errBroken = errors.New("fake upstream: connection reset")
