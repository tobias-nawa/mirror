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

// ErrPublishTimeChanged means the upstream now states another publish time than the one stored: the alert
// publish-time-changed (decision 0043). PutPublishTime leaves the stored time as it was.
var ErrPublishTimeChanged = errors.New("the publish time differs from the stored one")

// PublishKey names the version whose publish time is stored, the same on every mirror and every upstream of the
// package type. File is empty for the time of the whole version, or names the file where the package type gives a
// time per file, as PyPI does with upload-time.
type PublishKey struct {
	Type    string
	Package string
	Version string
	File    string
}

// String names the version for errors and logs. The names come from an upstream, so they are quoted.
func (k PublishKey) String() string {
	if k.File == "" {
		return fmt.Sprintf("%s package %q version %q", k.Type, k.Package, k.Version)
	}
	return fmt.Sprintf("%s package %q version %q file %q", k.Type, k.Package, k.Version, k.File)
}

// PublishTime is the first publish time mirror saw for a version or a file. It never changes.
type PublishTime struct {
	PublishKey
	// Published is the time the upstream stated. The store keeps microseconds.
	Published time.Time
	// FirstSeen is the time mirror first read it. It comes from the command, not from the clock of a node.
	FirstSeen time.Time
}

func (p PublishTime) check() error {
	switch {
	case p.Type == "" || p.Package == "" || p.Version == "":
		return errors.New("a publish time needs a package type, a package, and a version")
	case p.Published.IsZero():
		// A version without a time stores nothing and is blocked with publish-time-missing (decision 0043).
		return fmt.Errorf("publish time of %s: the time is missing", p.PublishKey)
	case p.FirstSeen.IsZero():
		return fmt.Errorf("publish time of %s: the time it was first seen is missing", p.PublishKey)
	}
	return errors.Join(checkTime("the publish time", p.Published), checkTime("the first-seen time", p.FirstSeen))
}

// PutPublishTime stores p if no time for its key exists, when mirror first reads the metadata of the version and
// before any download. The same time again is no change, and PutPublishTime returns nil; FirstSeen of a later put
// does not count. Another time returns a *PublishTimeConflict with the stored time, which wraps
// ErrPublishTimeChanged, and changes nothing.
func (a *Agreed) PutPublishTime(ctx context.Context, p PublishTime) error {
	if err := p.check(); err != nil {
		return err
	}
	stored, err := publishTime(ctx, a.tx, p.PublishKey)
	switch {
	case errors.Is(err, ErrNotFound):
		_, err = a.tx.ExecContext(ctx, `INSERT INTO publish_times
			(type, package, version, file, published_at, first_seen_at) VALUES (?, ?, ?, ?, ?, ?)`,
			p.Type, p.Package, p.Version, p.File, micros(p.Published), micros(p.FirstSeen))
		if err != nil {
			return fmt.Errorf("store the publish time of %s: %w", p.PublishKey, err)
		}
		return nil
	case err != nil:
		return err
	case micros(stored.Published) != micros(p.Published):
		return &PublishTimeConflict{Stored: stored}
	}
	return nil
}

// PublishTimeConflict is the error of PutPublishTime for a time that differs from the stored one.
type PublishTimeConflict struct {
	// Stored is the time in the database, which stays as it is.
	Stored PublishTime
}

func (e *PublishTimeConflict) Error() string {
	return fmt.Sprintf("publish time of %s: %v (%s); a publish time is never replaced", e.Stored.PublishKey,
		ErrPublishTimeChanged, e.Stored.Published.Format(time.RFC3339Nano))
}

// Unwrap returns ErrPublishTimeChanged.
func (e *PublishTimeConflict) Unwrap() error { return ErrPublishTimeChanged }

// PublishTime returns the stored time of key, or an error that wraps ErrNotFound.
func (s *Store) PublishTime(ctx context.Context, key PublishKey) (PublishTime, error) {
	return publishTime(ctx, s.db, key)
}

func publishTime(ctx context.Context, q querier, key PublishKey) (PublishTime, error) {
	var published, firstSeen int64
	err := q.QueryRowContext(ctx, `SELECT published_at, first_seen_at FROM publish_times
		WHERE type = ? AND package = ? AND version = ? AND file = ?`,
		key.Type, key.Package, key.Version, key.File).Scan(&published, &firstSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return PublishTime{}, fmt.Errorf("publish time of %s: %w", key, ErrNotFound)
	}
	if err != nil {
		return PublishTime{}, fmt.Errorf("read the publish time of %s: %w", key, err)
	}
	return PublishTime{PublishKey: key, Published: fromMicros(published), FirstSeen: fromMicros(firstSeen)}, nil
}

// SeenVersion is a version that mirror read the metadata of or downloaded a file of: a stored publish time of the
// version or of one file, or a hash record of one file, whose Published is zero.
type SeenVersion struct {
	Package, Version, File string
	Published              time.Time
}

// maxSeen bounds the rows SeenVersions reads for one package: more versions and files than any registry lists.
const maxSeen = 100000

// SeenVersions returns what the store holds of every version of the packages names of the package type typ: the
// publish times and the hash records, as many rows as they have files. The hash records are the public ones and,
// when mirror is not "", the private ones of that mirror; a public mirror passes "" and never sees the records of a
// mirror with credentials. The caller compares the versions in the form of the package type, since the store keeps
// them as the upstream wrote them.
func (s *Store) SeenVersions(ctx context.Context, typ, mirror string, names ...string) ([]SeenVersion, error) {
	if len(names) == 0 {
		return nil, nil
	}
	in := strings.TrimSuffix(strings.Repeat("?, ", len(names)), ", ")
	args := make([]any, 0, 3*len(names)+5)
	for _, n := range append([]string{typ}, names...) {
		args = append(args, n)
	}
	args = append(args, args...)
	args = append(args, mirror)
	for _, n := range append([]string{typ}, names...) {
		args = append(args, n)
	}
	args = append(args, maxSeen)
	rows, err := s.db.QueryContext(ctx, "SELECT package, version, file, published_at FROM publish_times "+
		"WHERE type = ? AND package IN ("+in+") UNION ALL SELECT package, version, file, 0 FROM hash_records "+
		"WHERE type = ? AND package IN ("+in+") UNION ALL SELECT package, version, file, 0 FROM mirror_hash_records "+
		"WHERE mirror = ? AND type = ? AND package IN ("+in+") LIMIT ?", args...)
	if err != nil {
		return nil, fmt.Errorf("read the versions seen of %s: %w", typ, err)
	}
	defer func() { _ = rows.Close() }()
	var out []SeenVersion
	for rows.Next() {
		var v SeenVersion
		var published int64
		if err := rows.Scan(&v.Package, &v.Version, &v.File, &published); err != nil {
			return nil, fmt.Errorf("read the versions seen of %s: %w", typ, err)
		}
		if published != 0 {
			v.Published = fromMicros(published)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the versions seen of %s: %w", typ, err)
	}
	return out, nil
}

// VersionSight is a version that the upstream metadata listed when a pull of one of its files was decided: the name
// in its normal form and the version as the exact key of its package type.
type VersionSight struct {
	Type, Package, Version string
	FirstSeen              time.Time
}

// PutVersionSight stores the sight s once; a sight that the database holds already is no change, and the time of a
// later one does not count. A name or a version longer than the schema allows is refused, and so is a new sight of a
// package that holds as many as the schema allows.
func (a *Agreed) PutVersionSight(ctx context.Context, s VersionSight) error {
	if s.Type == "" || s.Package == "" || s.Version == "" {
		return errors.New("a sight of a version needs its package type, package, and version")
	}
	if err := checkTime("the time of the sight", s.FirstSeen); err != nil {
		return err
	}
	var n int
	err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM version_sights WHERE type = ? AND package = ? AND
		version = ?`, s.Type, s.Package, s.Version).Scan(&n)
	if err == nil && n == 0 {
		_, err = a.tx.ExecContext(ctx, `INSERT INTO version_sights (type, package, version, first_seen_at)
			VALUES (?, ?, ?, ?)`, s.Type, s.Package, s.Version, micros(s.FirstSeen))
	}
	if err != nil {
		return fmt.Errorf("store the sight of a version of %s: %w", s.Type, err)
	}
	return nil
}

// VersionSighted reports whether the database holds a sight of version, in its exact key, under one of names.
func (s *Store) VersionSighted(ctx context.Context, typ, version string, names ...string) (bool, error) {
	if len(names) == 0 {
		return false, nil
	}
	args := []any{typ, version}
	for _, n := range names {
		args = append(args, n)
	}
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM version_sights WHERE type = ? AND version = ? AND "+
		"package IN ("+strings.TrimSuffix(strings.Repeat("?, ", len(names)), ", ")+")", args...).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("read the sights of %s: %w", typ, err)
	}
	return n > 0, nil
}
