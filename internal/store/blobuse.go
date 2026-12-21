// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// BlobServe is the store or a serve of the blob SHA256, the sha256 in hex, of Size bytes, by Mirror at At: node
// state (docs/concepts/09-storage-and-cache.md, "Terms added here", use).
type BlobServe struct {
	Mirror string
	SHA256 string
	Size   int64
	At     time.Time
}

// The writes of a use. A use that is recorded already keeps its start and takes the later serve, so a batch that
// is written late never moves a serve back.
const (
	putBlobPresent = `INSERT INTO blobs (sha256, size, state, stored_at) VALUES (?, ?, 'present', ?)
		ON CONFLICT (sha256) DO UPDATE SET state = 'present', size = excluded.size, stored_at = excluded.stored_at`
	putBlobKnown = `INSERT INTO blobs (sha256, size, state, stored_at) VALUES (?, ?, 'present', ?)
		ON CONFLICT (sha256) DO NOTHING`
	putUse = `INSERT INTO blob_uses (mirror, sha256, used_since, last_served_at)
		SELECT ?1, ?2, ?3, ?3 WHERE EXISTS (SELECT 1 FROM blobs WHERE sha256 = ?2 AND state = 'present')
		ON CONFLICT (mirror, sha256) DO UPDATE SET last_served_at = max(last_served_at, excluded.last_served_at)`
)

// RecordStoredBlob records step 8 of the write path: the blob is present since At with its size, and Mirror uses
// it since At, served at At, since the request that fetched it is served next. One transaction writes both.
func (s *Store) RecordStoredBlob(ctx context.Context, b BlobServe) error {
	if err := checkServe(b); err != nil {
		return err
	}
	return s.inTx(ctx, "the record of a stored blob", func(tx *sql.Tx) error {
		at := micros(b.At)
		if _, err := tx.ExecContext(ctx, putBlobPresent, b.SHA256, b.Size, at); err != nil {
			return fmt.Errorf("record the blob %s: %w", b.SHA256, err)
		}
		if _, err := tx.ExecContext(ctx, putUse, b.Mirror, b.SHA256, at); err != nil {
			return fmt.Errorf("record a use of the blob %s: %w", b.SHA256, err)
		}
		return nil
	})
}

// RecordBlobServes records serves in one transaction. A serve sends a blob only after its hash was checked, so a
// blob the database does not know yet, such as one stored before the uses were recorded, is added as present. A
// blob recorded as absent stays absent and gets no use: it was found missing or moved to quarantine after the
// serve, and only a new store makes it present again.
func (s *Store) RecordBlobServes(ctx context.Context, serves []BlobServe) error {
	for _, b := range serves {
		if err := checkServe(b); err != nil {
			return err
		}
	}
	if len(serves) == 0 {
		return nil
	}
	return s.inTx(ctx, "the record of serves", func(tx *sql.Tx) error {
		for _, b := range serves {
			at := micros(b.At)
			if _, err := tx.ExecContext(ctx, putBlobKnown, b.SHA256, b.Size, at); err != nil {
				return fmt.Errorf("record the blob %s: %w", b.SHA256, err)
			}
			if _, err := tx.ExecContext(ctx, putUse, b.Mirror, b.SHA256, at); err != nil {
				return fmt.Errorf("record a use of the blob %s: %w", b.SHA256, err)
			}
		}
		return nil
	})
}

// MarkBlobAbsent records that the file of the blob sum is missing or was moved to quarantine. The row and its uses
// stay, so the blob is known when it is stored again; an absent blob counts for no size. A blob the database does
// not know is left alone.
func (s *Store) MarkBlobAbsent(ctx context.Context, sum string) error {
	if err := s.execWrite(ctx, `UPDATE blobs SET state = 'absent' WHERE sha256 = ?`, sum); err != nil {
		return fmt.Errorf("record the blob %s as absent: %w", sum, err)
	}
	return nil
}

func checkServe(b BlobServe) error {
	switch {
	case b.Mirror == "":
		return errors.New("a use of a blob needs a mirror")
	case b.Size < 0:
		return fmt.Errorf("the blob %s has a negative size", b.SHA256)
	}
	return checkTime("the time of the serve", b.At)
}
