// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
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
	rows, err := s.db.QueryContext(ctx, `SELECT e.id, e.withdrawn, e.data, h.package, h.version, h.file, h.sha256
		FROM hash_records h JOIN feed_entries e ON e.type = h.type AND e.name IN (h.package, '*')
		WHERE h.type = ? AND NOT EXISTS (SELECT 1 FROM quarantine_marks q WHERE q.sha256 = h.sha256)
		ORDER BY h.package, h.version, h.file, e.id`, typ)
	if err != nil {
		return nil, fmt.Errorf("read the cached files that the feed may report for %s: %w", typ, err)
	}
	defer rows.Close()
	var out []FeedCandidate
	for rows.Next() {
		c := FeedCandidate{HashKey: HashKey{Type: typ}}
		var sum string
		c.FeedMatch, err = scanFeedMatch(rows, &c.Package, &c.Version, &c.File, &sum)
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

// The causes of a file in quarantine (docs/concepts/09-storage-and-cache.md).
const (
	CauseMalware     = "malware"
	CauseBlobDamaged = "blob-damaged"
)

// QuarantineFile is a file under quarantine/ of this node: node state. Expected is the name of the damaged blob for
// blob-damaged, and empty for malware.
type QuarantineFile struct {
	SHA256, Cause, Expected string
	MovedAt                 time.Time
}

// PutQuarantineFile records that this node moved a file to quarantine/. A file that is recorded already keeps its
// first record.
func (s *Store) PutQuarantineFile(ctx context.Context, f QuarantineFile) error {
	if err := checkTime("the time of the move to quarantine", f.MovedAt); err != nil {
		return err
	}
	err := s.execWrite(ctx, `INSERT INTO quarantine_files (sha256, cause, expected_sha256, moved_at)
		VALUES (?, ?, ?, ?) ON CONFLICT (sha256) DO NOTHING`, f.SHA256, f.Cause, nullString(f.Expected),
		micros(f.MovedAt))
	if err != nil {
		return fmt.Errorf("record the file %s in quarantine: %w", f.SHA256, err)
	}
	return nil
}

// Quarantined is a file in quarantine as the API lists it: a quarantine mark, which every node follows, or a file
// that this node keeps under quarantine/, or both.
type Quarantined struct {
	QuarantineFile
	// Mark is the quarantine mark of the file; its Type is empty when the file has none.
	Mark QuarantineMark
	// Size is the size of the blob of the bytes, or -1 when the database does not know it.
	Size int64
	// Mirrors are the mirrors that use the blob of the bytes, at most maxQuarantineMirrors; More is true when there
	// are more.
	Mirrors []string
	More    bool
}

// maxQuarantineMirrors is the maxItems of QuarantinedFile.mirrors in api/openapi.yaml.
const maxQuarantineMirrors = 100

// ErrTooMany means a read found more rows than it reads at once; the caller narrows the read.
var ErrTooMany = errors.New("more rows than one read takes")

// maxQuarantined bounds the files that QuarantinedFiles reads.
var maxQuarantined = 100000

// quarantinedBase holds every file with a quarantine mark or in quarantine/ of this node, with what the lists
// compare: blob, the blob of the bytes; moved, the time of the move or else of the mark; and cause.
const quarantinedBase = `SELECT k.sha256 AS sha256, ifnull(m.type, '') AS mtype, ifnull(m.package, '') AS mpackage,
	ifnull(m.version, '') AS mversion, ifnull(m.report, '') AS report, ifnull(m.marked_at, 0) AS marked,
	ifnull(f.cause, '') AS fcause, ifnull(f.expected_sha256, '') AS expected, ifnull(f.moved_at, 0) AS fmoved,
	ifnull(b.size, -1) AS size, coalesce(f.expected_sha256, k.sha256) AS blob,
	ifnull(coalesce(f.moved_at, m.marked_at), 0) AS moved,
	CASE WHEN m.type IS NOT NULL THEN 'malware' ELSE f.cause END AS cause
	FROM (SELECT sha256 FROM quarantine_marks UNION SELECT sha256 FROM quarantine_files) k
	LEFT JOIN quarantine_marks m ON m.sha256 = k.sha256
	LEFT JOIN quarantine_files f ON f.sha256 = k.sha256
	LEFT JOIN blobs b ON b.sha256 = coalesce(f.expected_sha256, k.sha256)`

const quarantinedQuery = `SELECT sha256, mtype, mpackage, mversion, report, marked, fcause, expected, fmoved, size
	FROM (` + quarantinedBase + `)`

// QuarantinedFiles returns every file with a quarantine mark or in quarantine/ of this node, ordered by sha256, or
// ErrTooMany beyond maxQuarantined. The API lists them through QuarantinedPage.
func (s *Store) QuarantinedFiles(ctx context.Context) ([]Quarantined, error) {
	out, err := s.quarantined(ctx, quarantinedQuery+" ORDER BY sha256 LIMIT ?", maxQuarantined+1)
	if err == nil && len(out) > maxQuarantined {
		return nil, fmt.Errorf("read the files in quarantine: %w", ErrTooMany)
	}
	return out, err
}

// QuarantineQuery selects a page of the files in quarantine, ordered by the time of the move, then by sha256.
type QuarantineQuery struct {
	// Mirror keeps the files whose blob the mirror uses, Package those with a mark of the package, and Cause those
	// of the cause; "" keeps every file.
	Mirror, Package, Cause string
	Desc                   bool
	// AfterKey and AfterID are the time in microseconds and the sha256 of the last file of the page before; AfterID
	// "" starts at the beginning.
	AfterKey int64
	AfterID  string
	Limit    int
}

// QuarantinedPage returns one page of the files in quarantine.
func (s *Store) QuarantinedPage(ctx context.Context, q QuarantineQuery) ([]Quarantined, error) {
	where, args := []string{"1"}, []any{}
	for _, f := range []struct{ cond, v string }{
		{"EXISTS (SELECT 1 FROM blob_uses u WHERE u.sha256 = blob AND u.mirror = ?)", q.Mirror},
		{"mpackage = ?", q.Package}, {"cause = ?", q.Cause}} {
		if f.v != "" {
			where, args = append(where, f.cond), append(args, f.v)
		}
	}
	cmp, order := ">", "ASC"
	if q.Desc {
		cmp, order = "<", "DESC"
	}
	if q.AfterID != "" {
		where, args = append(where, "(moved, sha256) "+cmp+" (?, ?)"), append(args, q.AfterKey, q.AfterID)
	}
	args = append(args, q.Limit)
	return s.quarantined(ctx, `SELECT sha256, mtype, mpackage, mversion, report, marked, fcause, expected, fmoved,
		size FROM (`+quarantinedBase+`) WHERE `+strings.Join(where, " AND ")+
		" ORDER BY moved "+order+", sha256 "+order+" LIMIT ?", args...)
}

// QuarantinedFile returns one file of QuarantinedFiles, or an error that wraps ErrNotFound.
func (s *Store) QuarantinedFile(ctx context.Context, sum string) (Quarantined, error) {
	return quarantinedFile(ctx, s.db, sum)
}

// QuarantinedFile is Store.QuarantinedFile in the transaction of a, so that a change compares what it removes.
func (a *Agreed) QuarantinedFile(ctx context.Context, sum string) (Quarantined, error) {
	return quarantinedFile(ctx, a.tx, sum)
}

func quarantinedFile(ctx context.Context, q queryer, sum string) (Quarantined, error) {
	out, err := readQuarantined(ctx, q, quarantinedQuery+" WHERE sha256 = ?", sum)
	switch {
	case err != nil:
		return Quarantined{}, err
	case len(out) == 0:
		return Quarantined{}, fmt.Errorf("file %s in quarantine: %w", sum, ErrNotFound)
	}
	return out[0], nil
}

func (s *Store) quarantined(ctx context.Context, query string, args ...any) ([]Quarantined, error) {
	return readQuarantined(ctx, s.db, query, args...)
}

func readQuarantined(ctx context.Context, db queryer, query string, args ...any) ([]Quarantined, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("read the files in quarantine: %w", err)
	}
	defer rows.Close()
	var out []Quarantined
	for rows.Next() {
		var q Quarantined
		var marked, moved int64
		var sum string
		if err := rows.Scan(&q.SHA256, &q.Mark.Type, &q.Mark.Package, &q.Mark.Version, &q.Mark.Report, &marked,
			&q.Cause, &q.Expected, &moved, &q.Size); err != nil {
			return nil, fmt.Errorf("read the files in quarantine: %w", err)
		}
		sum = q.SHA256
		// The schema allows only 64 lower-case hex digits, so this decodes into exactly 32 bytes.
		_, _ = hex.Decode(q.Mark.SHA256[:], []byte(sum))
		q.Mark.MarkedAt, q.MovedAt = fromMicros(marked), fromMicros(moved)
		if q.Mark.Type != "" {
			q.Cause = CauseMalware
		}
		if moved == 0 {
			q.MovedAt = q.Mark.MarkedAt
		}
		out = append(out, q)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the files in quarantine: %w", err)
	}
	return out, quarantineMirrors(ctx, db, out)
}

// quarantineMirrors fills the mirrors of each file of files: those that use the blob of its bytes, by name. It
// reads the uses of at most mirrorBatch blobs at once, under the limit of parameters of one statement.
func quarantineMirrors(ctx context.Context, db queryer, files []Quarantined) error {
	at := make(map[string][]int, len(files))
	var blobs []any
	for i, f := range files {
		blob := f.SHA256
		if f.Expected != "" {
			blob = f.Expected
		}
		if _, ok := at[blob]; !ok {
			blobs = append(blobs, blob)
		}
		at[blob] = append(at[blob], i)
	}
	for len(blobs) > 0 {
		n := min(len(blobs), mirrorBatch)
		if err := addMirrors(ctx, db, files, at, blobs[:n]); err != nil {
			return err
		}
		blobs = blobs[n:]
	}
	return nil
}

// mirrorBatch is the number of blobs whose uses one statement reads.
var mirrorBatch = 500

func addMirrors(ctx context.Context, db queryer, files []Quarantined, at map[string][]int, blobs []any) error {
	marks := strings.Repeat(", ?", len(blobs))[2:]
	rows, err := db.QueryContext(ctx, `SELECT u.sha256, u.mirror FROM blob_uses u WHERE u.sha256 IN (`+marks+`)
		ORDER BY u.sha256, u.mirror`, blobs...)
	if err != nil {
		return fmt.Errorf("read the mirrors of the files in quarantine: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sum, mirror string
		if err := rows.Scan(&sum, &mirror); err != nil {
			return fmt.Errorf("read the mirrors of the files in quarantine: %w", err)
		}
		for _, i := range at[sum] {
			if len(files[i].Mirrors) == maxQuarantineMirrors {
				files[i].More = true
				continue
			}
			files[i].Mirrors = append(files[i].Mirrors, mirror)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read the mirrors of the files in quarantine: %w", err)
	}
	return nil
}

// RemoveQuarantined removes the quarantine mark of the file sum and the record that this node keeps it, in the
// transaction of a. It returns an error that wraps ErrNotFound when there was neither.
func (a *Agreed) RemoveQuarantined(ctx context.Context, sum string) error {
	var n int64
	for _, table := range []string{"quarantine_marks", "quarantine_files"} {
		res, err := a.tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE sha256 = ?", sum)
		if err != nil {
			return fmt.Errorf("remove the file %s from quarantine: %w", sum, err)
		}
		// SQLite always reports the rows of a DELETE.
		k, _ := res.RowsAffected()
		n += k
	}
	if n == 0 {
		return fmt.Errorf("file %s in quarantine: %w", sum, ErrNotFound)
	}
	return nil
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
