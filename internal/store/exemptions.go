// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Exemption is one exemption of the database: one exact version on one mirror until Expires
// (docs/concepts/04-policy-model.md, "Entries and exemptions").
type Exemption struct {
	ID int64
	// Mirror is the mirror, and Type its package type when the exemption was granted.
	Mirror, Type, Package, Version string
	Owner, Reason                  string
	Expires                        time.Time
	// RequestID is the request it approved, 0 for a grant without a request.
	RequestID int64
	// RequestedBy and ApprovedBy are actors in the form of the audit log; for a grant both are the granting user.
	RequestedBy, ApprovedBy string
	ApprovedAt              time.Time
}

// The states of a request as the database holds them. A request that is open after the end of its block reads as
// closed; the core derives that from BlockUntil, and stores it when the user asks for the version again.
const (
	RequestOpen      = "open"
	RequestApproved  = "approved"
	RequestRejected  = "rejected"
	RequestWithdrawn = "withdrawn"
	RequestClosed    = "closed"
)

// ExemptionRequest is one request for an exemption.
type ExemptionRequest struct {
	ID                             int64
	Mirror, Type, Package, Version string
	Reason                         string
	// RequesterID is the user the request belongs to; RequestedBy the token that asked, as an actor.
	RequesterID int64
	RequestedBy string
	// BlockCode is the block when it was asked; BlockUntil the end of the cooldown, zero for publish-time-missing.
	BlockCode  string
	BlockUntil time.Time
	CreatedAt  time.Time
	State      string
	// DecidedBy and DecidedAt are empty while the request is open. RejectionReason is set for a rejected request,
	// and ExemptionID for an approved one.
	DecidedBy       string
	DecidedAt       time.Time
	RejectionReason string
	ExemptionID     int64
}

func (e Exemption) check() error {
	switch {
	case e.Mirror == "" || e.Type == "" || e.Package == "" || e.Version == "" || e.Owner == "" || e.Reason == "":
		return errors.New("an exemption needs a mirror, a package type, a package, a version, an owner, and a reason")
	case e.RequestedBy == "" || e.ApprovedBy == "":
		return errors.New("an exemption needs the actors that asked for it and approved it")
	case !e.Expires.After(e.ApprovedAt):
		return errors.New("an exemption ends after its approval")
	}
	if err := checkTime("the expiry of the exemption", e.Expires); err != nil {
		return err
	}
	return checkTime("the time of the approval", e.ApprovedAt)
}

const exemptionColumns = "id, mirror, type, package, version, owner, reason, expires_at, ifnull(request_id, 0), " +
	"requested_by, approved_by, approved_at"

// AddExemption grants e and returns it with its id. The schema refuses a second exemption for a version whose
// exemption is active at e.ApprovedAt.
func (a *Agreed) AddExemption(ctx context.Context, e Exemption) (Exemption, error) {
	if err := e.check(); err != nil {
		return Exemption{}, err
	}
	var request any
	if e.RequestID != 0 {
		request = e.RequestID
	}
	res, err := a.tx.ExecContext(ctx, "INSERT INTO exemptions (mirror, type, package, version, owner, reason, "+
		"expires_at, request_id, requested_by, approved_by, approved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		e.Mirror, e.Type, e.Package, e.Version, e.Owner, e.Reason, micros(e.Expires), request, e.RequestedBy,
		e.ApprovedBy, micros(e.ApprovedAt))
	if err == nil {
		e.ID, err = res.LastInsertId()
	}
	if err == nil {
		err = a.countEntryChange(ctx)
	}
	if err != nil {
		return Exemption{}, fmt.Errorf("grant an exemption: %w", err)
	}
	e.Expires, e.ApprovedAt = fromMicros(micros(e.Expires)), fromMicros(micros(e.ApprovedAt))
	return e, nil
}

// ShortenExemption moves the expiry of the exemption id to expires, which the schema allows only earlier. It
// returns an error that wraps ErrNotFound when there is no such exemption.
func (a *Agreed) ShortenExemption(ctx context.Context, id int64, expires time.Time) error {
	if err := checkTime("the expiry of the exemption", expires); err != nil {
		return err
	}
	return a.changeOne(ctx, "shorten exemption", id, "UPDATE exemptions SET expires_at = ? WHERE id = ?",
		micros(expires), id)
}

// RemoveExemption revokes the exemption id. It returns an error that wraps ErrNotFound when there is no such
// exemption.
func (a *Agreed) RemoveExemption(ctx context.Context, id int64) error {
	return a.changeOne(ctx, "revoke exemption", id, "DELETE FROM exemptions WHERE id = ?", id)
}

// changeOne runs a statement that changes the exemption id and counts the change of the policy.
func (a *Agreed) changeOne(ctx context.Context, what string, id int64, query string, args ...any) error {
	res, err := a.tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("%s %d: %w", what, id, err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("%s %d: %w", what, id, errors.Join(err, ErrNotFound))
	}
	if err := a.countEntryChange(ctx); err != nil {
		return fmt.Errorf("%s %d: %w", what, id, err)
	}
	return nil
}

// Exemption returns the exemption id in the transaction of a, or an error that wraps ErrNotFound.
func (a *Agreed) Exemption(ctx context.Context, id int64) (Exemption, error) {
	return readExemption(ctx, a.tx, id)
}

// Exemptions returns the exemptions of the mirror in the transaction of a, expired ones too, ordered by id.
func (a *Agreed) Exemptions(ctx context.Context, mirror string) ([]Exemption, error) {
	return readExemptions(ctx, a.tx, mirror)
}

// Exemption returns the exemption id, or an error that wraps ErrNotFound.
func (s *Store) Exemption(ctx context.Context, id int64) (Exemption, error) {
	return readExemption(ctx, s.db, id)
}

// Exemptions returns the exemptions of the mirror, or of every mirror for an empty name, expired ones too, ordered
// by id. The core reads them with the entries after every change that EntryChanges counts.
func (s *Store) Exemptions(ctx context.Context, mirror string) ([]Exemption, error) {
	return readExemptions(ctx, s.db, mirror)
}

func readExemption(ctx context.Context, q queryer, id int64) (Exemption, error) {
	e, err := scanExemption(q.QueryRowContext(ctx, "SELECT "+exemptionColumns+" FROM exemptions WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Exemption{}, fmt.Errorf("exemption %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return Exemption{}, fmt.Errorf("read exemption %d: %w", id, err)
	}
	return e, nil
}

func readExemptions(ctx context.Context, q queryer, mirror string) ([]Exemption, error) {
	query, args := "SELECT "+exemptionColumns+" FROM exemptions", []any{}
	if mirror != "" {
		query, args = query+" WHERE mirror = ?", append(args, mirror)
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY id", args...)
	if err != nil {
		return nil, fmt.Errorf("read exemptions: %w", err)
	}
	defer rows.Close()
	var out []Exemption
	for rows.Next() {
		e, err := scanExemption(rows)
		if err != nil {
			return nil, fmt.Errorf("read exemptions: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read exemptions: %w", err)
	}
	return out, nil
}

func scanExemption(row interface{ Scan(...any) error }) (Exemption, error) {
	var e Exemption
	var expires, approved int64
	if err := row.Scan(&e.ID, &e.Mirror, &e.Type, &e.Package, &e.Version, &e.Owner, &e.Reason, &expires,
		&e.RequestID, &e.RequestedBy, &e.ApprovedBy, &approved); err != nil {
		return Exemption{}, err
	}
	e.Expires, e.ApprovedAt = fromMicros(expires), fromMicros(approved)
	return e, nil
}

// MalwareRelease is one release of the database: one exact version on one mirror that the feed reports as malware,
// served until Expires (docs/concepts/04-policy-model.md, "Entries and exemptions").
type MalwareRelease struct {
	ID int64
	// Mirror is the mirror, and Type its package type when the release was made.
	Mirror, Type, Package, Version string
	Owner, Reason                  string
	Expires                        time.Time
	// ReleasedBy is the user who made the release, as an actor in the form of the audit log.
	ReleasedBy string
	ReleasedAt time.Time
	// Reports are the ids of the feed records that listed the version when the release was made, at least one and
	// at most MaxReleaseReports: the release counts only while every record that lists the version is one of them.
	Reports []string
}

// MaxReleaseReports is the most feed reports one release answers; a version with more is not released.
const MaxReleaseReports = 100

// MaxReportID is the longest id of a feed record that a release stores, in bytes: OSV ids are far shorter, and 100
// of them fit in the notes of one audit log entry.
const MaxReportID = 64

func (r MalwareRelease) check() error {
	if len(r.Reports) == 0 || len(r.Reports) > MaxReleaseReports {
		return fmt.Errorf("a release names 1 to %d feed reports", MaxReleaseReports)
	}
	for _, id := range r.Reports {
		if id == "" || len(id) > MaxReportID {
			return fmt.Errorf("the id of a feed report is 1 to %d bytes", MaxReportID)
		}
	}
	switch {
	case r.Mirror == "" || r.Type == "" || r.Package == "" || r.Version == "" || r.Owner == "" || r.Reason == "":
		return errors.New("a release needs a mirror, a package type, a package, a version, an owner, and a reason")
	case r.ReleasedBy == "":
		return errors.New("a release needs the actor that made it")
	case !r.Expires.After(r.ReleasedAt):
		return errors.New("a release ends after it was made")
	}
	if err := checkTime("the expiry of the release", r.Expires); err != nil {
		return err
	}
	return checkTime("the time of the release", r.ReleasedAt)
}

const releaseColumns = "id, mirror, type, package, version, owner, reason, expires_at, released_by, released_at, " +
	"reports"

// AddMalwareRelease stores r and returns it with its id. The schema refuses a second release for a version whose
// release is active at r.ReleasedAt.
func (a *Agreed) AddMalwareRelease(ctx context.Context, r MalwareRelease) (MalwareRelease, error) {
	if err := r.check(); err != nil {
		return MalwareRelease{}, err
	}
	reports, err := json.Marshal(r.Reports)
	if err != nil {
		return MalwareRelease{}, fmt.Errorf("store a release: %w", err)
	}
	res, err := a.tx.ExecContext(ctx, "INSERT INTO malware_releases (mirror, type, package, version, owner, "+
		"reason, expires_at, released_by, released_at, reports) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", r.Mirror,
		r.Type, r.Package, r.Version, r.Owner, r.Reason, micros(r.Expires), r.ReleasedBy, micros(r.ReleasedAt),
		string(reports))
	if err == nil {
		r.ID, err = res.LastInsertId()
	}
	if err == nil {
		err = a.countEntryChange(ctx)
	}
	if err != nil {
		return MalwareRelease{}, fmt.Errorf("store a release: %w", err)
	}
	r.Expires, r.ReleasedAt = fromMicros(micros(r.Expires)), fromMicros(micros(r.ReleasedAt))
	r.Reports = slices.Clone(r.Reports)
	return r, nil
}

// RemoveMalwareRelease removes the release id. It returns an error that wraps ErrNotFound when there is no such
// release.
func (a *Agreed) RemoveMalwareRelease(ctx context.Context, id int64) error {
	return a.changeOne(ctx, "remove release", id, "DELETE FROM malware_releases WHERE id = ?", id)
}

// MalwareRelease returns the release id in the transaction of a, or an error that wraps ErrNotFound.
func (a *Agreed) MalwareRelease(ctx context.Context, id int64) (MalwareRelease, error) {
	return readRelease(ctx, a.tx, id)
}

// MalwareReleases returns the releases of the mirror in the transaction of a, expired ones too, ordered by id.
func (a *Agreed) MalwareReleases(ctx context.Context, mirror string) ([]MalwareRelease, error) {
	return readReleases(ctx, a.tx, mirror)
}

// MalwareRelease returns the release id, or an error that wraps ErrNotFound.
func (s *Store) MalwareRelease(ctx context.Context, id int64) (MalwareRelease, error) {
	return readRelease(ctx, s.db, id)
}

// MalwareReleases returns the releases of the mirror, or of every mirror for an empty name, expired ones too,
// ordered by id. The core reads them with the entries after every change that EntryChanges counts.
func (s *Store) MalwareReleases(ctx context.Context, mirror string) ([]MalwareRelease, error) {
	return readReleases(ctx, s.db, mirror)
}

func readRelease(ctx context.Context, q queryer, id int64) (MalwareRelease, error) {
	r, err := scanRelease(q.QueryRowContext(ctx, "SELECT "+releaseColumns+" FROM malware_releases WHERE id = ?",
		id))
	if errors.Is(err, sql.ErrNoRows) {
		return MalwareRelease{}, fmt.Errorf("release %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return MalwareRelease{}, fmt.Errorf("read release %d: %w", id, err)
	}
	return r, nil
}

func readReleases(ctx context.Context, q queryer, mirror string) ([]MalwareRelease, error) {
	query, args := "SELECT "+releaseColumns+" FROM malware_releases", []any{}
	if mirror != "" {
		query, args = query+" WHERE mirror = ?", append(args, mirror)
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY id", args...)
	if err != nil {
		return nil, fmt.Errorf("read releases: %w", err)
	}
	defer rows.Close()
	var out []MalwareRelease
	for rows.Next() {
		r, err := scanRelease(rows)
		if err != nil {
			return nil, fmt.Errorf("read releases: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read releases: %w", err)
	}
	return out, nil
}

func scanRelease(row interface{ Scan(...any) error }) (MalwareRelease, error) {
	var r MalwareRelease
	var expires, released int64
	var reports string
	if err := row.Scan(&r.ID, &r.Mirror, &r.Type, &r.Package, &r.Version, &r.Owner, &r.Reason, &expires,
		&r.ReleasedBy, &released, &reports); err != nil {
		return MalwareRelease{}, err
	}
	// The schema holds a JSON array with one id or more; a row that is not one fails the read, so a release never
	// answers every report by mistake.
	if err := json.Unmarshal([]byte(reports), &r.Reports); err != nil || len(r.Reports) == 0 {
		return MalwareRelease{}, errors.New("the feed reports of a release cannot be read")
	}
	r.Expires, r.ReleasedAt = fromMicros(expires), fromMicros(released)
	return r, nil
}
