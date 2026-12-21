// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The reads of the admin API and the user API on what a node stored: the packages and versions it holds a record of,
// and the blobs, their uses, and their sizes (docs/concepts/09-storage-and-cache.md). They write nothing.

// StoredPackage is a package that the node holds a record of: a publish time, a hash record, or a sight of one of its
// versions. Name is the name as the store holds it; LastSeen is the latest time such a record was first written.
type StoredPackage struct {
	Name     string
	LastSeen time.Time
}

// Packages returns those of names, packages of the package type typ, that the node holds a record of, ordered by
// name. Without names it returns none: a list of every package goes through MirrorPackages, which the database pages.
func (s *Store) Packages(ctx context.Context, typ string, names ...string) ([]StoredPackage, error) {
	if len(names) == 0 {
		return nil, nil
	}
	// Numbered parameters, so each part of the union reads the same names.
	marks, args := make([]string, len(names)), []any{typ}
	for i, n := range names {
		marks[i] = "?" + strconv.Itoa(i+2)
		args = append(args, n)
	}
	only := " AND package IN (" + strings.Join(marks, ", ") + ")"
	rows, err := s.db.QueryContext(ctx, `SELECT package, max(first_seen_at), 0 FROM (
		SELECT package, first_seen_at FROM publish_times WHERE type = ?1`+only+`
		UNION ALL SELECT package, first_seen_at FROM hash_records WHERE type = ?1`+only+`
		UNION ALL SELECT package, first_seen_at FROM version_sights WHERE type = ?1`+only+`)
		GROUP BY package ORDER BY package`, args...)
	if err != nil {
		return nil, fmt.Errorf("read the packages of %s: %w", typ, err)
	}
	found, err := scanPackages(rows)
	out := make([]StoredPackage, len(found))
	for i, p := range found {
		out[i] = p.StoredPackage
	}
	return out, err
}

// MirrorPackage is a package that a mirror fetched a file of, with ID, the rowid of one of its hash records, which
// names its place in the list of MirrorPackages.
type MirrorPackage struct {
	StoredPackage
	ID int64
}

// PackageQuery selects a page of the packages of one mirror.
type PackageQuery struct {
	// Mirror and Type name the mirror and its package type; Prefix keeps the names that start with it, byte by byte.
	Mirror, Type, Prefix string
	// ByFetched sorts by LastSeen, otherwise by name; Desc sorts descending. Ties go by name.
	ByFetched, Desc bool
	// AfterID is the ID of the last package of the page before, and AfterKey its LastSeen in microseconds when the
	// list sorts by it; AfterID 0 starts at the beginning.
	AfterKey, AfterID int64
	Limit             int
}

// MirrorPackages returns one page of the packages that the mirror fetched a file of: those with a hash record whose
// blob the mirror uses. Hash records, publish times, and sights belong to the package type and not to one mirror,
// so they alone do not tell which mirror fetched a package.
func (s *Store) MirrorPackages(ctx context.Context, q PackageQuery) ([]MirrorPackage, error) {
	key, cmp, order := "name", ">", "ASC"
	if q.ByFetched {
		key = "seen"
	}
	if q.Desc {
		cmp, order = "<", "DESC"
	}
	page := ""
	if q.AfterID != 0 {
		page = " WHERE (" + key + ", name) " + cmp + " (?5, (SELECT package FROM hash_records WHERE rowid = ?4))"
		if !q.ByFetched {
			page = " WHERE name " + cmp + " (SELECT package FROM hash_records WHERE rowid = ?4)"
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT name, seen, rid FROM (SELECT g.name AS name, g.rid AS rid, max(
		ifnull((SELECT max(first_seen_at) FROM publish_times WHERE type = ?1 AND package = g.name), 0),
		ifnull((SELECT max(first_seen_at) FROM hash_records WHERE type = ?1 AND package = g.name), 0),
		ifnull((SELECT max(first_seen_at) FROM version_sights WHERE type = ?1 AND package = g.name), 0)) AS seen
		FROM (SELECT h.package AS name, min(h.rowid) AS rid FROM blob_uses u
			JOIN hash_records h ON h.sha256 = u.sha256 AND h.type = ?1
			WHERE u.mirror = ?2 AND h.package >= ?3 AND substr(h.package, 1, length(?3)) = ?3
			GROUP BY h.package) g)`+page+" ORDER BY "+key+" "+order+", name "+order+" LIMIT ?6",
		q.Type, q.Mirror, q.Prefix, q.AfterID, q.AfterKey, q.Limit)
	if err != nil {
		return nil, fmt.Errorf("read the packages of the mirror %s: %w", q.Mirror, err)
	}
	return scanPackages(rows)
}

func scanPackages(rows *sql.Rows) ([]MirrorPackage, error) {
	defer rows.Close()
	var out []MirrorPackage
	for rows.Next() {
		var p MirrorPackage
		var seen int64
		if err := rows.Scan(&p.Name, &seen, &p.ID); err != nil {
			return nil, fmt.Errorf("read the packages: %w", err)
		}
		p.LastSeen = fromMicros(seen)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the packages: %w", err)
	}
	return out, nil
}

// VersionSights returns the sights of the versions of the package name of the package type typ.
func (s *Store) VersionSights(ctx context.Context, typ, name string) ([]VersionSight, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version, first_seen_at FROM version_sights
		WHERE type = ? AND package = ? ORDER BY version`, typ, name)
	if err != nil {
		return nil, fmt.Errorf("read the sights of a package of %s: %w", typ, err)
	}
	defer rows.Close()
	var out []VersionSight
	for rows.Next() {
		v := VersionSight{Type: typ, Package: name}
		var seen int64
		if err := rows.Scan(&v.Version, &seen); err != nil {
			return nil, fmt.Errorf("read the sights of a package of %s: %w", typ, err)
		}
		v.FirstSeen = fromMicros(seen)
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the sights of a package of %s: %w", typ, err)
	}
	return out, nil
}

// PackageHashRecords returns the hash records of every file of the package name of the package type typ, at most
// as many as SeenVersions reads.
func (s *Store) PackageHashRecords(ctx context.Context, typ, name string) ([]HashRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version, file, sha256, size, ifnull(type_hash_alg, ''),
		ifnull(type_hash, ''), first_seen_at, source FROM hash_records WHERE type = ? AND package = ?
		ORDER BY version, file LIMIT ?`, typ, name, maxSeen)
	if err != nil {
		return nil, fmt.Errorf("read the hash records of a package of %s: %w", typ, err)
	}
	defer rows.Close()
	var out []HashRecord
	for rows.Next() {
		r := HashRecord{HashKey: HashKey{Type: typ, Package: name}}
		var sum, source string
		var seen int64
		err := rows.Scan(&r.Version, &r.File, &sum, &r.Size, &r.TypeHashAlg, &r.TypeHash, &seen, &source)
		if err == nil {
			// The schema allows only 64 lower-case hex digits, so this decodes into exactly 32 bytes.
			_, err = hex.Decode(r.SHA256[:], []byte(sum))
		}
		if err != nil {
			return nil, fmt.Errorf("read the hash records of a package of %s: %w", typ, err)
		}
		r.FirstSeen, r.Source = fromMicros(seen), HashSource(source)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the hash records of a package of %s: %w", typ, err)
	}
	return out, nil
}

// FileState is what the node holds of one file of a mirror.
type FileState struct {
	// Cached: the mirror uses a blob of the file, and the blob is present on this node.
	Cached bool
	// Quarantined: the file has a quarantine mark, or this node keeps it in quarantine.
	Quarantined bool
}

// FileStates returns the state of each file by its sha256 in hex, for the mirror. A file the node holds nothing of
// is not in the map.
func (s *Store) FileStates(ctx context.Context, mirror string, sums []string) (map[string]FileState, error) {
	out := map[string]FileState{}
	if len(sums) == 0 {
		return out, nil
	}
	values := strings.TrimSuffix(strings.Repeat("(?), ", len(sums)), ", ")
	args := make([]any, 0, len(sums)+1)
	for _, sum := range sums {
		args = append(args, sum)
	}
	args = append(args, mirror)
	rows, err := s.db.QueryContext(ctx, `WITH k(sha256) AS (VALUES `+values+`) SELECT k.sha256,
		EXISTS (SELECT 1 FROM blob_uses u JOIN blobs b ON b.sha256 = u.sha256
			WHERE u.mirror = ? AND u.sha256 = k.sha256 AND b.state = 'present'),
		EXISTS (SELECT 1 FROM quarantine_marks m WHERE m.sha256 = k.sha256)
			OR EXISTS (SELECT 1 FROM quarantine_files f WHERE f.sha256 = k.sha256)
		FROM k`, args...)
	if err != nil {
		return nil, fmt.Errorf("read the state of the files of mirror %s: %w", mirror, err)
	}
	defer rows.Close()
	for rows.Next() {
		var sum string
		var st FileState
		if err := rows.Scan(&sum, &st.Cached, &st.Quarantined); err != nil {
			return nil, fmt.Errorf("read the state of the files of mirror %s: %w", mirror, err)
		}
		if st.Cached || st.Quarantined {
			out[sum] = st
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the state of the files of mirror %s: %w", mirror, err)
	}
	return out, nil
}

// Blob is a file under blobs/ of this node with what its uses add to it.
type Blob struct {
	SHA256   string
	Size     int64
	StoredAt time.Time
	// Uses counts the files of mirrors that use the blob: a use of a mirror for each hash record of its bytes.
	Uses int64
	// LastServed is the latest serve of any use; zero when it was never served.
	LastServed time.Time
	// Pinned is true when a pin covers one of its uses.
	Pinned bool
}

// BlobQuery selects a page of the blobs that are present on this node.
type BlobQuery struct {
	// Mirror and Package keep the blobs that a mirror uses, or that hold a file of a package; "" keeps every blob.
	Mirror, Package string
	// Pinned keeps the blobs whose Pinned is *Pinned; nil keeps every blob.
	Pinned *bool
	// ByServed sorts by LastServed, otherwise by Size; Desc sorts descending. Ties go by SHA256.
	ByServed, Desc bool
	// After is the position after which the page starts: the sort value and the sha256 of the last blob of the
	// page before. AfterID "" starts at the beginning.
	AfterKey int64
	AfterID  string
	Limit    int
}

// The parts of the query of the blobs. A use counts once for each hash record of its bytes; a pin covers a use when
// its mirror is the mirror of the use and it names the package, and the version unless it names none, of one of
// those records.
const (
	blobUseFiles = `FROM blob_uses u JOIN hash_records h ON h.sha256 = u.sha256`
	blobPinned   = `EXISTS (SELECT 1 ` + blobUseFiles + ` JOIN pins p ON p.mirror = u.mirror AND p.package = h.package
		AND (p.version IS NULL OR p.version = h.version) WHERE u.sha256 = b.sha256)`
	blobColumns = `b.sha256 AS sha256, b.size AS size, b.stored_at AS stored,
		(SELECT count(*) ` + blobUseFiles + ` WHERE u.sha256 = b.sha256) AS uses,
		ifnull((SELECT max(last_served_at) FROM blob_uses u WHERE u.sha256 = b.sha256), 0) AS served, ` +
		blobPinned + ` AS pinned`
)

// Blobs returns one page of the blobs that are present on this node.
func (s *Store) Blobs(ctx context.Context, q BlobQuery) ([]Blob, error) {
	where := []string{"b.state = 'present'"}
	var args []any
	if q.Mirror != "" {
		where = append(where, "EXISTS (SELECT 1 FROM blob_uses u WHERE u.sha256 = b.sha256 AND u.mirror = ?)")
		args = append(args, q.Mirror)
	}
	if q.Package != "" {
		where = append(where, "EXISTS (SELECT 1 "+blobUseFiles+" WHERE u.sha256 = b.sha256 AND h.package = ?)")
		args = append(args, q.Package)
	}
	if q.Pinned != nil {
		where = append(where, blobPinned+" = ?")
		args = append(args, *q.Pinned)
	}
	key, cmp, order := "size", ">", "ASC"
	if q.ByServed {
		key = "served"
	}
	if q.Desc {
		cmp, order = "<", "DESC"
	}
	page := ""
	if q.AfterID != "" {
		page = " WHERE (" + key + ", sha256) " + cmp + " (?, ?)"
		args = append(args, q.AfterKey, q.AfterID)
	}
	args = append(args, q.Limit)
	rows, err := s.db.QueryContext(ctx, "SELECT * FROM (SELECT "+blobColumns+" FROM blobs b WHERE "+
		strings.Join(where, " AND ")+")"+page+
		" ORDER BY "+key+" "+order+", sha256 "+order+" LIMIT ?", args...)
	if err != nil {
		return nil, fmt.Errorf("read the blobs: %w", err)
	}
	return scanBlobs(rows)
}

// BlobOf returns the blob sum, present or not, or an error that wraps ErrNotFound.
func (s *Store) BlobOf(ctx context.Context, sum string) (Blob, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+blobColumns+" FROM blobs b WHERE b.sha256 = ?", sum)
	if err != nil {
		return Blob{}, fmt.Errorf("read the blob %s: %w", sum, err)
	}
	out, err := scanBlobs(rows)
	switch {
	case err != nil:
		return Blob{}, err
	case len(out) == 0:
		return Blob{}, fmt.Errorf("blob %s: %w", sum, ErrNotFound)
	}
	return out[0], nil
}

func scanBlobs(rows *sql.Rows) ([]Blob, error) {
	defer rows.Close()
	var out []Blob
	for rows.Next() {
		var b Blob
		var stored, served int64
		if err := rows.Scan(&b.SHA256, &b.Size, &stored, &b.Uses, &served, &b.Pinned); err != nil {
			return nil, fmt.Errorf("read the blobs: %w", err)
		}
		b.StoredAt = fromMicros(stored)
		if served != 0 {
			b.LastServed = fromMicros(served)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the blobs: %w", err)
	}
	return out, nil
}

// BlobUse is a file of a mirror that uses a blob: the use of the mirror and one hash record of the bytes.
type BlobUse struct {
	Mirror, Package, Version, File string
	LastServed                     time.Time
	Pinned                         bool
	ID                             int64
}

// BlobUseQuery selects a page of the uses of the blob SHA256, ordered by mirror, package, version, and file.
type BlobUseQuery struct {
	SHA256 string
	// AfterMirror and AfterID are the mirror and the ID of the last use of the page before; AfterID 0 starts at the
	// beginning.
	AfterMirror string
	AfterID     int64
	Limit       int
}

// BlobUses returns one page of the files of mirrors that use a blob. ID of a use is the rowid of its hash record.
func (s *Store) BlobUses(ctx context.Context, q BlobUseQuery) ([]BlobUse, error) {
	page := ""
	if q.AfterID != 0 {
		page = ` AND (u.mirror, h.package, h.version, h.file, h.type) >
			(SELECT ?2, package, version, file, type FROM hash_records WHERE rowid = ?3)`
	}
	rows, err := s.db.QueryContext(ctx, `SELECT u.mirror, h.package, h.version, h.file, u.last_served_at,
		EXISTS (SELECT 1 FROM pins p WHERE p.mirror = u.mirror AND p.package = h.package
			AND (p.version IS NULL OR p.version = h.version)), h.rowid
		`+blobUseFiles+` WHERE u.sha256 = ?1`+page+` ORDER BY u.mirror, h.package, h.version, h.file, h.type
		LIMIT ?4`, q.SHA256, q.AfterMirror, q.AfterID, q.Limit)
	if err != nil {
		return nil, fmt.Errorf("read the uses of the blob %s: %w", q.SHA256, err)
	}
	defer rows.Close()
	var out []BlobUse
	for rows.Next() {
		var u BlobUse
		var served int64
		if err := rows.Scan(&u.Mirror, &u.Package, &u.Version, &u.File, &served, &u.Pinned, &u.ID); err != nil {
			return nil, fmt.Errorf("read the uses of the blob %s: %w", q.SHA256, err)
		}
		u.LastServed = fromMicros(served)
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the uses of the blob %s: %w", q.SHA256, err)
	}
	return out, nil
}

// CacheSize is what the present blobs of this node take: all of them, or those that one mirror uses. A blob that
// several mirrors use counts in full for each of them and once for the whole (docs/concepts/09-storage-and-cache.md).
type CacheSize struct {
	// Mirror is "" for the whole cache.
	Mirror       string
	Bytes, Blobs int64
	PinnedBytes  int64
}

// QuarantineUse is what quarantine/ of this node holds: the files the node keeps there, and the bytes of those whose
// size the database knows from their blob.
type QuarantineUse struct {
	Files, Bytes int64
}

// CacheSizes returns the use of the whole cache, one entry per mirror that uses a present blob, ordered by name, and
// the use of quarantine/.
func (s *Store) CacheSizes(ctx context.Context) (CacheSize, []CacheSize, QuarantineUse, error) {
	var all CacheSize
	var q QuarantineUse
	err := s.db.QueryRowContext(ctx, `SELECT ifnull(sum(b.size), 0), count(*),
		ifnull(sum(CASE WHEN `+blobPinned+` THEN b.size ELSE 0 END), 0),
		(SELECT count(*) FROM quarantine_files),
		(SELECT ifnull(sum(x.size), 0) FROM quarantine_files f
			JOIN blobs x ON x.sha256 = coalesce(f.expected_sha256, f.sha256))
		FROM blobs b WHERE b.state = 'present'`).Scan(&all.Bytes, &all.Blobs, &all.PinnedBytes, &q.Files, &q.Bytes)
	if err != nil {
		return CacheSize{}, nil, QuarantineUse{}, fmt.Errorf("read the use of the cache: %w", err)
	}
	per, err := s.mirrorUses(ctx)
	if err != nil {
		return CacheSize{}, nil, QuarantineUse{}, err
	}
	return all, per, q, nil
}

func (s *Store) mirrorUses(ctx context.Context) ([]CacheSize, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT u.mirror, sum(b.size), count(*), ifnull(sum(CASE WHEN EXISTS
		(SELECT 1 FROM hash_records h JOIN pins p ON p.package = h.package
			AND (p.version IS NULL OR p.version = h.version)
			WHERE h.sha256 = u.sha256 AND p.mirror = u.mirror) THEN b.size ELSE 0 END), 0)
		FROM blob_uses u JOIN blobs b ON b.sha256 = u.sha256 WHERE b.state = 'present'
		GROUP BY u.mirror ORDER BY u.mirror`)
	if err != nil {
		return nil, fmt.Errorf("read the use of the cache: %w", err)
	}
	defer rows.Close()
	var out []CacheSize
	for rows.Next() {
		var m CacheSize
		if err := rows.Scan(&m.Mirror, &m.Bytes, &m.Blobs, &m.PinnedBytes); err != nil {
			return nil, fmt.Errorf("read the use of the cache: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the use of the cache: %w", err)
	}
	return out, nil
}

// PutBlob records that this node stores the blob sum of size bytes since storedAt: node state. A blob that is
// recorded already is present again, with its new time.
func (s *Store) PutBlob(ctx context.Context, sum string, size int64, storedAt time.Time) error {
	if err := checkTime("the time of the blob", storedAt); err != nil {
		return err
	}
	err := s.execWrite(ctx, `INSERT INTO blobs (sha256, size, state, stored_at) VALUES (?, ?, 'present', ?)
		ON CONFLICT (sha256) DO UPDATE SET state = 'present', size = excluded.size, stored_at = excluded.stored_at`,
		sum, size, micros(storedAt))
	if err != nil {
		return fmt.Errorf("record the blob %s: %w", sum, err)
	}
	return nil
}

// PutBlobUse records that the mirror uses the blob sum since since, last served at served; the zero time is never.
// A use that is recorded already keeps its start and takes the later serve.
func (s *Store) PutBlobUse(ctx context.Context, mirror, sum string, since, served time.Time) error {
	var last int64
	if !served.IsZero() {
		if err := checkTime("the time of the serve", served); err != nil {
			return err
		}
		last = micros(served)
	}
	if err := checkTime("the start of the use", since); err != nil {
		return err
	}
	err := s.execWrite(ctx, `INSERT INTO blob_uses (mirror, sha256, used_since, last_served_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (mirror, sha256) DO UPDATE SET last_served_at = max(last_served_at, excluded.last_served_at)`,
		mirror, sum, micros(since), last)
	if err != nil {
		return fmt.Errorf("record a use of the blob %s: %w", sum, err)
	}
	return nil
}
