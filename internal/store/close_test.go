// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// TestCloseAfterCanceledWrite closes the store right after a write whose context ended: database/sql then rolls the
// transaction back in a goroutine of its own, which can still hold the connection, and with it the database file and
// its journal, when Close runs.
func TestCloseAfterCanceledWrite(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	key := writeKey(t, dir, "database.key")
	errStop := errors.New("stop")
	for i := range 20 {
		s := mustOpen(t, filepath.Join(dir, "mirror-"+strconv.Itoa(i)+".db"), key)
		ctx, cancel := context.WithCancel(context.Background())
		err := s.WriteAgreed(ctx, func(a *Agreed) error {
			if err := a.SetSetting(ctx, Setting{Key: "k", Value: "v", ChangedBy: "local:test",
				ChangedAt: time.Now()}); err != nil {
				return err
			}
			cancel()
			// Let the rollback goroutine of database/sql start before WriteAgreed rolls back itself.
			runtime.Gosched()
			return errStop
		})
		if !errors.Is(err, errStop) {
			t.Fatalf("WriteAgreed = %v, want the error of fn", err)
		}
		mustClose(t, s)
	}
}
