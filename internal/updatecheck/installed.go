// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updatecheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/store"
)

// maxUpdatedFile bounds the read of the file updated; ParseUpdated refuses a larger one.
const maxUpdatedFile = 8 << 10

// RecordInstall reads the file updated that `mirror update` wrote into dir, the folder of the database, writes the
// audit log entry update.install with the account that ran the update, and removes the file, as the start does with
// restored (docs/concepts/11-host-operation.md, Restore). It returns the entry, or nil without the file. A file that
// cannot be read or parsed stops the start: the update would be missing from the audit log.
func RecordInstall(ctx context.Context, dir string, st *store.Store, log *audit.Log, now time.Time) (
	*audit.Entry, error) {
	path := filepath.Join(dir, release.UpdatedFile)
	data, err := readSmall(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w. mirror update wrote it before the restart; mirror starts after the audit "+
			"log has the update", path, err)
	}
	u, err := release.ParseUpdated(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w. Check the update, write its facts down, then remove the file", path, err)
	}
	ev := audit.Event{Time: now, Kind: audit.UpdateInstall, Actor: audit.Local(u.Account, "unknown"),
		Version: u.To, Notes: installNotes(u)}
	var entry audit.Entry
	err = st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		var err error
		entry, err = log.Append(ctx, w, ev)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("%s: the audit log entry update.install: %w", path, err)
	}
	if err := os.Remove(path); err != nil {
		return nil, fmt.Errorf("%s: the audit log has the update, but the file stays: %w. Remove it, or the next "+
			"start writes the entry again", path, err)
	}
	return &entry, nil
}

// installNotes are the facts of the update: the old and the new version, the flags, and the time of the swap.
func installNotes(u release.Updated) []audit.Note {
	notes := []audit.Note{{Name: "from", Value: u.From}, {Name: "to", Value: u.To},
		{Name: "pinned", Value: strconv.FormatBool(u.Pinned)},
		{Name: "skip_cooldown", Value: strconv.FormatBool(u.SkipCooldown)},
		{Name: "updated_at", Value: u.Time.UTC().Format(time.RFC3339)}}
	if u.Restore != "" {
		notes = append(notes, audit.Note{Name: "restore", Value: u.Restore})
	}
	return notes
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxUpdatedFile))
}
