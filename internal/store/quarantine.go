// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// QuarantineMark says that the feed reported the version of a file as malware: every node moves its copy of the
// file to quarantine/ (docs/concepts/09-storage-and-cache.md, rule 8). A mark is agreed state.
type QuarantineMark struct {
	SHA256  [32]byte
	Type    string
	Package string
	Version string
	// Report is the id of the feed record, such as an OSV id.
	Report string
	// MarkedAt comes from the caller, not from the clock of a node.
	MarkedAt time.Time
}

// PutQuarantineMark stores m. A file that has a mark already keeps it, and PutQuarantineMark returns false.
func (a *Agreed) PutQuarantineMark(ctx context.Context, m QuarantineMark) (bool, error) {
	if m.Type == "" || m.Package == "" || m.Version == "" || m.Report == "" || m.MarkedAt.IsZero() {
		return false, errors.New("a quarantine mark needs a package type, a package, a version, a report, and a time")
	}
	if err := checkTime("the time of the quarantine mark", m.MarkedAt); err != nil {
		return false, err
	}
	res, err := a.tx.ExecContext(ctx, `INSERT INTO quarantine_marks (sha256, type, package, version, report, marked_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (sha256) DO NOTHING`,
		hex.EncodeToString(m.SHA256[:]), m.Type, m.Package, m.Version, m.Report, micros(m.MarkedAt))
	if err != nil {
		return false, fmt.Errorf("store the quarantine mark of %s package %q version %q: %w", m.Type, m.Package,
			m.Version, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store the quarantine mark of %s package %q version %q: %w", m.Type, m.Package,
			m.Version, err)
	}
	return n == 1, nil
}

// QuarantineMark returns the mark of the file with the hash sum, or an error that wraps ErrNotFound.
func (s *Store) QuarantineMark(ctx context.Context, sum [32]byte) (QuarantineMark, error) {
	m := QuarantineMark{SHA256: sum}
	var marked int64
	err := s.db.QueryRowContext(ctx, `SELECT type, package, version, report, marked_at FROM quarantine_marks
		WHERE sha256 = ?`, hex.EncodeToString(sum[:])).Scan(&m.Type, &m.Package, &m.Version, &m.Report, &marked)
	if errors.Is(err, sql.ErrNoRows) {
		return QuarantineMark{}, fmt.Errorf("quarantine mark of %x: %w", sum, ErrNotFound)
	}
	if err != nil {
		return QuarantineMark{}, fmt.Errorf("read the quarantine mark of %x: %w", sum, err)
	}
	m.MarkedAt = fromMicros(marked)
	return m, nil
}

// FeedCandidate is a file with a hash record and no quarantine mark whose package has a feed entry.
type FeedCandidate struct {
	HashKey
	SHA256 [32]byte
	FeedMatch
}

// FeedCandidates returns, for the package type typ, every file with a hash record and no quarantine mark whose
// package name equals the name of a feed entry, or has an entry named "*", once per such entry. The hash record
// holds the name as the adapter normalized it, and the feed stores the same form, so equal bytes are the same
// package. The caller checks the version against the entry.
func (s *Store) FeedCandidates(ctx context.Context, typ string) ([]FeedCandidate, error) {
	// The private records of mirrors with credentials count too: a private upstream can serve a package that the
	// feed reports.
	rows, err := s.db.QueryContext(ctx, `SELECT e.id, e.withdrawn, e.data, h.mirror, h.package, h.version, h.file,
		h.sha256 FROM (SELECT '' AS mirror, type, package, version, file, sha256 FROM hash_records
		UNION ALL SELECT mirror, type, package, version, file, sha256 FROM mirror_hash_records) h
		JOIN feed_entries e ON e.type = h.type AND e.name IN (h.package, '*')
		WHERE h.type = ? AND NOT EXISTS (SELECT 1 FROM quarantine_marks q WHERE q.sha256 = h.sha256)
		ORDER BY h.package, h.version, h.file, h.mirror, e.id`, typ)
	if err != nil {
		return nil, fmt.Errorf("read the cached files that the feed may report for %s: %w", typ, err)
	}
	defer rows.Close()
	var out []FeedCandidate
	for rows.Next() {
		c := FeedCandidate{HashKey: HashKey{Type: typ}}
		var sum string
		c.FeedMatch, err = scanFeedMatch(rows, &c.Mirror, &c.Package, &c.Version, &c.File, &sum)
		if err == nil {
			// The schema allows only 64 lower-case hex digits, so this decodes into exactly 32 bytes.
			_, err = hex.Decode(c.SHA256[:], []byte(sum))
		}
		if err != nil {
			return nil, fmt.Errorf("read the cached files that the feed may report for %s: %w", typ, err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the cached files that the feed may report for %s: %w", typ, err)
	}
	return out, nil
}

// CacheUse is the use of the cache of this node: the blobs that are present, and the bytes of each mirror's uses
// (docs/concepts/09-storage-and-cache.md, "Terms"). A blob that two mirrors use counts once in Bytes and once for
// each mirror.
type CacheUse struct {
	Blobs, Bytes int64
	Mirrors      map[string]MirrorCacheUse
}

// MirrorCacheUse is the use of the cache by one mirror.
type MirrorCacheUse struct {
	Blobs, Bytes int64
}

// CacheUse reads the use of the cache from the tables blobs and blob_uses.
func (s *Store) CacheUse(ctx context.Context) (CacheUse, error) {
	var out CacheUse
	err := s.db.QueryRowContext(ctx, "SELECT count(*), coalesce(sum(size), 0) FROM blobs WHERE state = 'present'").
		Scan(&out.Blobs, &out.Bytes)
	if err != nil {
		return CacheUse{}, fmt.Errorf("read the use of the cache: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT u.mirror, count(*), coalesce(sum(b.size), 0) FROM blob_uses u
		JOIN blobs b ON b.sha256 = u.sha256 WHERE b.state = 'present' GROUP BY u.mirror ORDER BY u.mirror`)
	if err != nil {
		return CacheUse{}, fmt.Errorf("read the use of the cache: %w", err)
	}
	defer rows.Close()
	out.Mirrors = map[string]MirrorCacheUse{}
	for rows.Next() {
		var name string
		var m MirrorCacheUse
		if err := rows.Scan(&name, &m.Blobs, &m.Bytes); err != nil {
			return CacheUse{}, fmt.Errorf("read the use of the cache: %w", err)
		}
		out.Mirrors[name] = m
	}
	return out, rows.Err()
}
