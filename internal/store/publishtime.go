// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ErrPublishTimeChanged means the upstream now states another publish time than the one stored: the alert
// publish-time-changed (decision 0043). PutPublishTime leaves the stored time as it was.
var ErrPublishTimeChanged = errors.New("the publish time differs from the stored one")

// PublishKey names the version whose publish time is stored. Mirror is "" for the time that every mirror without
// credentials of the package type shares, or the name of a mirror with credentials, whose times no other mirror
// reads (docs/concepts/09-storage-and-cache.md, Scope of records). File is empty for the time of the whole version,
// or names the file where the package type gives a time per file, as PyPI does with upload-time.
type PublishKey struct {
	Mirror  string
	Type    string
	Package string
	Version string
	File    string
}

// String names the version for errors and logs. The names come from an upstream, so they are quoted.
func (k PublishKey) String() string {
	s := fmt.Sprintf("%s package %q version %q", k.Type, k.Package, k.Version)
	if k.File != "" {
		s += fmt.Sprintf(" file %q", k.File)
	}
	if k.Mirror != "" {
		s += fmt.Sprintf(" of mirror %q", k.Mirror)
	}
	return s
}

// table is the table of the time of k, and the condition and the arguments that select it.
func (k PublishKey) table() (table, where string, args []any) {
	return scoped("publish_times", k.Mirror, "type = ? AND package = ? AND version = ? AND file = ?",
		k.Type, k.Package, k.Version, k.File)
}

// scoped is the public table, or the table of the private rows of mirror with the mirror in the condition.
func scoped(table, mirror, where string, args ...any) (string, string, []any) {
	if mirror == "" {
		return table, where, args
	}
	return "mirror_" + table, "mirror = ? AND " + where, append([]any{mirror}, args...)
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
		table, _, args := p.table()
		cols := "type, package, version, file, published_at, first_seen_at"
		if p.Mirror != "" {
			cols = "mirror, " + cols
		}
		args = append(args, micros(p.Published), micros(p.FirstSeen))
		_, err = a.tx.ExecContext(ctx, "INSERT INTO "+table+" ("+cols+") VALUES ("+
			strings.TrimSuffix(strings.Repeat("?, ", len(args)), ", ")+")", args...)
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
	table, where, args := key.table()
	err := q.QueryRowContext(ctx, "SELECT published_at, first_seen_at FROM "+table+" WHERE "+where, args...).
		Scan(&published, &firstSeen)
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
// publish times and the hash records, as many rows as they have files. They are the public ones and, when mirror is
// not "", the private ones of that mirror; a public mirror passes "" and never sees the rows of a mirror with
// credentials. A mirror with credentials decides by its own times only, so a public time counts for it as a version
// seen without a time. The caller compares the versions in the form of the package type, since the store keeps them as the
// upstream wrote them.
func (s *Store) SeenVersions(ctx context.Context, typ, mirror string, names ...string) ([]SeenVersion, error) {
	if len(names) == 0 {
		return nil, nil
	}
	in := strings.TrimSuffix(strings.Repeat("?, ", len(names)), ", ")
	public := append([]any{typ}, anys(names)...)
	private := append([]any{mirror}, public...)
	args := slices.Concat(public, public, private, private, []any{maxSeen})
	publicTime := "published_at"
	if mirror != "" {
		publicTime = "0"
	}
	rows, err := s.db.QueryContext(ctx, "SELECT package, version, file, "+publicTime+" FROM publish_times "+
		"WHERE type = ? AND package IN ("+in+") UNION ALL SELECT package, version, file, 0 FROM hash_records "+
		"WHERE type = ? AND package IN ("+in+") UNION ALL SELECT package, version, file, published_at "+
		"FROM mirror_publish_times WHERE mirror = ? AND type = ? AND package IN ("+in+") UNION ALL "+
		"SELECT package, version, file, 0 FROM mirror_hash_records WHERE mirror = ? AND type = ? AND "+
		"package IN ("+in+") LIMIT ?", args...)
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

func anys(names []string) []any {
	out := make([]any, len(names))
	for i, n := range names {
		out[i] = n
	}
	return out
}

// VersionSight is a version that the upstream metadata listed when a pull of one of its files was decided: the name
// in its normal form and the version as the exact key of its package type. Mirror is "" or a mirror with
// credentials, as in PublishKey.
type VersionSight struct {
	Mirror                 string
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
	table, where, args := scoped("version_sights", s.Mirror, "type = ? AND package = ? AND version = ?", s.Type,
		s.Package, s.Version)
	cols := "type, package, version, first_seen_at"
	if s.Mirror != "" {
		cols = "mirror, " + cols
	}
	var n int
	err := a.tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE "+where, args...).Scan(&n)
	if err == nil && n == 0 {
		args = append(args, micros(s.FirstSeen))
		_, err = a.tx.ExecContext(ctx, "INSERT INTO "+table+" ("+cols+") VALUES ("+
			strings.TrimSuffix(strings.Repeat("?, ", len(args)), ", ")+")", args...)
	}
	if err != nil {
		return fmt.Errorf("store the sight of a version of %s: %w", s.Type, err)
	}
	return nil
}

// VersionSighted reports whether the database holds a sight of version, in its exact key, under one of names: a
// public one or, when mirror is not "", one of that mirror, as SeenVersions reads them.
func (s *Store) VersionSighted(ctx context.Context, typ, mirror, version string, names ...string) (bool, error) {
	if len(names) == 0 {
		return false, nil
	}
	in := strings.TrimSuffix(strings.Repeat("?, ", len(names)), ", ")
	public := append([]any{typ, version}, anys(names)...)
	args := slices.Concat(public, []any{mirror}, public)
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM version_sights WHERE type = ? AND version = ? "+
		"AND package IN ("+in+")) + (SELECT count(*) FROM mirror_version_sights WHERE mirror = ? AND type = ? AND "+
		"version = ? AND package IN ("+in+"))", args...).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("read the sights of %s: %w", typ, err)
	}
	return n > 0, nil
}
