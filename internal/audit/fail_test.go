// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/tobias-nawa/mirror/internal/store"
)

// TestExportFails checks that an export whose database read fails at any step returns the error, and that a full
// export after the failures holds every entry and every head.
func TestExportFails(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	incident(t, l)
	var out bytes.Buffer
	var n int
	sweep(t, "Export", func(ctx context.Context) error {
		out.Reset()
		var err error
		n, err = l.Export(ctx, Filter{}, &out)
		return err
	})
	if lines := bytes.Count(out.Bytes(), []byte("\n")); n == 0 || lines != n+1 {
		t.Errorf("export after the sweep: %d entries in %d lines, want the entries and one head", n, lines)
	}
}

// failAfter is a writer that fails once it has taken n writes.
type failAfter struct{ n int }

func (w *failAfter) Write(p []byte) (int, error) {
	if w.n == 0 {
		return 0, errors.New("disk full")
	}
	w.n--
	return len(p), nil
}

// TestExportHeadWriteFails checks that an export reports a writer that fails while it writes the heads.
func TestExportHeadWriteFails(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	entries := mustRecord(t, l, serve(0), serve(1))
	if _, err := l.Export(context.Background(), Filter{}, &failAfter{n: len(entries)}); err == nil {
		t.Error("export to a writer that fails at the heads passed")
	}
}

// TestAppendFails checks that Append reports a database that fails and writes no entry.
func TestAppendFails(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	err := l.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		cancel()
		_, err := l.Append(ctx, w, serve(0))
		return err
	})
	if err == nil {
		t.Fatal("Append with a canceled context passed")
	}
	if id, err := l.st.LastAuditID(context.Background()); err != nil || id != 0 {
		t.Errorf("entries after the failed Append: last id %d, %v", id, err)
	}
}
