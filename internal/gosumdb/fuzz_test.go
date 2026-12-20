// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gosumdb

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/store"
)

// memState is a State in memory, so that the fuzzer opens no database file per input.
type memState struct {
	mu     sync.Mutex
	latest []byte
	cache  map[string][]byte
}

func (m *memState) SumDBLatest(context.Context, string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.latest == nil {
		return nil, store.ErrNotFound
	}
	return m.latest, nil
}

func (m *memState) SwapSumDBLatest(_ context.Context, _ string, old, next []byte, _ int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !bytes.Equal(m.latest, old) {
		return store.ErrConflict
	}
	m.latest = next
	return nil
}

func (m *memState) SumDBCache(_ context.Context, file string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d, ok := m.cache[file]; ok {
		return d, nil
	}
	return nil, store.ErrNotFound
}

func (m *memState) PutSumDBCache(_ context.Context, file string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache[file] = data
	return nil
}

// FuzzLookupAnswer sends hostile lookup answers: a lookup returns a record only when the answer is the one the
// database signed, and otherwise an error that wraps ecosystem.ErrNotFound.
func FuzzLookupAnswer(f *testing.F) {
	s := newSetup(f)
	s.f.add(mod, ver, "demo")
	s.f.add("example.com/other", ver, "other")
	good := capture(s.f)
	f.Add(good)
	f.Add(bytes.Replace(good, []byte("example.com/Demo"), []byte("example.com/Evil"), 1))
	f.Add([]byte("0\n\n"))
	f.Add([]byte("9223372036854775807\nexample.com/Demo v1.0.0 h1:x\n\ngo.sum database tree\n1\nAA==\n\n"))
	f.Fuzz(func(t *testing.T, answer []byte) {
		s.f.set(func(f *fakeDB) { f.override = answer })
		d, err := New(Options{State: &memState{cache: map[string][]byte{}}, Client: s.f.srv.Client(),
			URL: s.f.srv.URL, Keys: []string{s.ed.vkey, s.ml.vkey}, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		got, err := d.Lookup(context.Background(), mod, ver)
		switch {
		case err == nil && !bytes.Equal(answer, good):
			// Another answer with the same record and a valid tree head is fine; a record of other lines is not.
			if !bytes.Contains(good, got) {
				t.Fatalf("Lookup accepted %q and returned %q", answer, got)
			}
		case err != nil && !errors.Is(err, ecosystem.ErrNotFound):
			t.Fatalf("Lookup = %v, want an error that wraps ErrNotFound", err)
		}
	})
}

// capture returns the answer of the database to the lookup of mod and ver.
func capture(f *fakeDB) []byte {
	resp, err := f.srv.Client().Get(f.srv.URL + "/lookup/example.com/!demo@" + ver)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	if _, err := b.ReadFrom(resp.Body); err != nil {
		panic(err)
	}
	return b.Bytes()
}
