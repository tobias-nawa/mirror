// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestWriteWaitsForItsTurn holds the turn of the writes and starts each kind of write with a context that ends: the
// write waits for the turn, not for the lock of SQLite, and fails with the error of its context.
func TestWriteWaitsForItsTurn(t *testing.T) {
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	end, err := s.takeWriteTurn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	writes := []struct {
		name  string
		write func(context.Context) error
	}{
		{"statement", func(ctx context.Context) error { return s.PutSumDBCache(ctx, "lookup/a", []byte("answer")) }},
		{"transaction", func(ctx context.Context) error {
			return s.WriteAgreed(ctx, func(*Agreed) error { return nil })
		}},
		{"feed source", func(ctx context.Context) error {
			return s.PutFeedSource(ctx, FeedSource{Ecosystem: "Go", ReadAt: time.Now()})
		}},
	}
	for _, w := range writes {
		t.Run(w.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
			defer cancel()
			if err := w.write(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("write while another one has the turn = %v, want the deadline of its context", err)
			}
		})
	}
	end()
	if err := writes[0].write(context.Background()); err != nil {
		t.Errorf("write after the turn ended = %v", err)
	}
}

// TestWritesTakeTheTurn keeps every write of the package in writeturn.go, where it takes the turn of the writes. A
// write that went to the pool directly would meet the other writes of this process at the lock of SQLite again.
func TestWritesTakeTheTurn(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "writeturn.go" {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, call := range []string{"db.Exec", "db.Begin", "db.Conn"} {
			if strings.Contains(string(src), call) {
				t.Errorf("%s calls %s; write through execWrite or inTx", name, call)
			}
		}
	}
}
