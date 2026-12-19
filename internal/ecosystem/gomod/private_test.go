// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"sync/atomic"
	"testing"

	"context"
)

// countingSums counts the lookups in the checksum database.
type countingSums struct{ n atomic.Int32 }

func (s *countingSums) Lookup(context.Context, string, string) ([]byte, error) {
	s.n.Add(1)
	return nil, errBroken
}

// TestPrivateModuleNotLookedUp checks decision 0042: the path of a private module never goes to the checksum
// database, and its files have no hash from it.
func TestPrivateModuleNotLookedUp(t *testing.T) {
	const enc = "example.com/corp/m/@v/v1.0.0"
	for _, path := range []string{enc + ".zip", enc + ".mod"} {
		sums := &countingSums{}
		a := New(Options{Sums: sums})
		f := newFakeFetcher()
		f.docs[enc+".info"] = infoDoc("v1.0.0", "2024-01-02T03:04:05Z")
		req, err := a.Parse("GET", path, "")
		if err != nil {
			t.Fatal(err)
		}
		req.Private = true
		md, err := a.Metadata(t.Context(), f, req)
		if err != nil {
			t.Fatal(err)
		}
		if sums.n.Load() != 0 {
			t.Errorf("%s: %d lookups in the checksum database, want none", path, sums.n.Load())
		}
		for _, file := range md.Versions[0].Files {
			if len(file.Hashes) != 0 {
				t.Errorf("%s: file %s has hashes %v", path, file.Path, file.Hashes)
			}
		}
		req.Private = false
		if _, err := a.Metadata(t.Context(), f, req); err == nil || sums.n.Load() != 1 {
			t.Errorf("%s: a public module was not looked up: %v", path, err)
		}
	}
}
