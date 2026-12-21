// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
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

// UseOfBlob is a use of a present blob, as a cleanup run reads it (docs/concepts/09-storage-and-cache.md,
// "Eviction").
type UseOfBlob struct {
	Mirror, SHA256 string
	// Size is the size of the blob.
	Size int64
	// LastUsed is the last serve of the use, or its start when the mirror never served it.
	LastUsed time.Time
	// Pinned is true when a pin of the database for the mirror of the use names the package, and the version unless
	// it names none, of a hash record of the blob.
	Pinned bool
}

// usesOfBlobs reads the uses of present blobs; the condition where narrows them, with its arguments.
const usesOfBlobs = `SELECT u.mirror, u.sha256, b.size, max(u.last_served_at, u.used_since),
		EXISTS (SELECT 1 FROM hash_records h JOIN pins p ON p.type = h.type AND p.package = h.package
			AND (p.version IS NULL OR p.version = h.version) WHERE h.sha256 = u.sha256 AND p.mirror = u.mirror)
	FROM blob_uses u JOIN blobs b ON b.sha256 = u.sha256 WHERE b.state = 'present'`

// UsesOfBlobs returns every use of a present blob, ordered by sha256 and mirror; with sums, only the uses of those
// blobs.
func (s *Store) UsesOfBlobs(ctx context.Context, sums ...string) ([]UseOfBlob, error) {
	q, args := usesOfBlobs, []any{}
	if len(sums) > 0 {
		q += " AND u.sha256 IN (" + strings.TrimSuffix(strings.Repeat("?, ", len(sums)), ", ") + ")"
		for _, sum := range sums {
			args = append(args, sum)
		}
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY u.sha256, u.mirror", args...)
	if err != nil {
		return nil, fmt.Errorf("read the uses of the blobs: %w", err)
	}
	defer rows.Close()
	var out []UseOfBlob
	for rows.Next() {
		var u UseOfBlob
		var at int64
		if err := rows.Scan(&u.Mirror, &u.SHA256, &u.Size, &at, &u.Pinned); err != nil {
			return nil, fmt.Errorf("read the uses of the blobs: %w", err)
		}
		u.LastUsed = fromMicros(at)
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the uses of the blobs: %w", err)
	}
	return out, nil
}

// UnusedBlob is a present blob that no mirror uses, such as one of a removed mirror.
type UnusedBlob struct {
	SHA256 string
	Size   int64
}

// UnusedBlobs returns the present blobs without a use, ordered by sha256.
func (s *Store) UnusedBlobs(ctx context.Context) ([]UnusedBlob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT b.sha256, b.size FROM blobs b WHERE b.state = 'present'
		AND NOT EXISTS (SELECT 1 FROM blob_uses u WHERE u.sha256 = b.sha256) ORDER BY b.sha256`)
	if err != nil {
		return nil, fmt.Errorf("read the unused blobs: %w", err)
	}
	defer rows.Close()
	var out []UnusedBlob
	for rows.Next() {
		var b UnusedBlob
		if err := rows.Scan(&b.SHA256, &b.Size); err != nil {
			return nil, fmt.Errorf("read the unused blobs: %w", err)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the unused blobs: %w", err)
	}
	return out, nil
}

// BlobsOfPackage returns the sha256 of every file of the package name of the package type typ that has a hash
// record, or of its version when version is not "".
func (s *Store) BlobsOfPackage(ctx context.Context, typ, name, version string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT sha256 FROM hash_records WHERE type = ? AND package = ?
		AND (? = '' OR version = ?) ORDER BY sha256`, typ, name, version, version)
	if err != nil {
		return nil, fmt.Errorf("read the files of a package: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sum string
		if err := rows.Scan(&sum); err != nil {
			return nil, fmt.Errorf("read the files of a package: %w", err)
		}
		out = append(out, sum)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the files of a package: %w", err)
	}
	return out, nil
}

// CacheWriter ends uses and removes blobs in the transaction of an audit log entry, so an eviction and its entry
// commit together.
type CacheWriter struct {
	tx *sql.Tx
}

// Cache returns the writer of the uses and blobs in the transaction of w.
func (w *AuditWriter) Cache() *CacheWriter { return &CacheWriter{tx: w.tx} }

// EndUse ends the use of the blob sum by the mirror. It returns the number of uses of the blob that are left.
func (w *CacheWriter) EndUse(ctx context.Context, mirror, sum string) (int, error) {
	if _, err := w.tx.ExecContext(ctx, `DELETE FROM blob_uses WHERE mirror = ? AND sha256 = ?`, mirror, sum); err != nil {
		return 0, fmt.Errorf("end a use of the blob %s: %w", sum, err)
	}
	var left int
	if err := w.tx.QueryRowContext(ctx, `SELECT count(*) FROM blob_uses WHERE sha256 = ?`, sum).Scan(&left); err != nil {
		return 0, fmt.Errorf("count the uses of the blob %s: %w", sum, err)
	}
	return left, nil
}

// pinnedUse reports whether a pin of the database covers a use of the blob ?1: the use of the mirror ?2, or any use
// when ?2 is empty. It is the pin condition of usesOfBlobs.
const pinnedUse = `SELECT EXISTS (SELECT 1 FROM hash_records h JOIN pins p ON p.type = h.type AND p.package = h.package
	AND (p.version IS NULL OR p.version = h.version) JOIN blob_uses u ON u.sha256 = h.sha256 AND u.mirror = p.mirror
	WHERE h.sha256 = ?1 AND (?2 = '' OR u.mirror = ?2))`

// Pinned reports whether a pin of the database covers the use of the blob sum by the mirror, or any use of it when
// mirror is "". An eviction asks it in its own transaction, so a pin that was added after the eviction read the
// uses still keeps the blob.
func (w *CacheWriter) Pinned(ctx context.Context, mirror, sum string) (bool, error) {
	var pinned bool
	if err := w.tx.QueryRowContext(ctx, pinnedUse, sum, mirror).Scan(&pinned); err != nil {
		return false, fmt.Errorf("read the pins of the blob %s: %w", sum, err)
	}
	return pinned, nil
}

// EndUses ends every use of the blob sum.
func (w *CacheWriter) EndUses(ctx context.Context, sum string) error {
	if _, err := w.tx.ExecContext(ctx, `DELETE FROM blob_uses WHERE sha256 = ?`, sum); err != nil {
		return fmt.Errorf("end the uses of the blob %s: %w", sum, err)
	}
	return nil
}

// DropBlob removes the row of the blob sum when no use of it is left, and reports whether it did; the caller then
// deletes the file. The hash records stay.
func (w *CacheWriter) DropBlob(ctx context.Context, sum string) (bool, error) {
	res, err := w.tx.ExecContext(ctx, `DELETE FROM blobs WHERE sha256 = ?
		AND NOT EXISTS (SELECT 1 FROM blob_uses u WHERE u.sha256 = blobs.sha256)`, sum)
	if err != nil {
		return false, fmt.Errorf("remove the blob %s: %w", sum, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("remove the blob %s: %w", sum, err)
	}
	return n > 0, nil
}
