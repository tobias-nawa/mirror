// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

func (r ExemptionRequest) check() error {
	switch {
	case r.Mirror == "" || r.Type == "" || r.Package == "" || r.Version == "" || r.Reason == "":
		return errors.New("a request needs a mirror, a package type, a package, a version, and a reason")
	case r.RequesterID < 1 || r.RequestedBy == "":
		return errors.New("a request needs the user it belongs to and the actor that asked")
	case r.BlockCode == "cooldown-active" && r.BlockUntil.IsZero():
		return errors.New("a request for a version in its cooldown needs the end of the cooldown")
	}
	if err := checkTime("the end of the block", r.BlockUntil); err != nil {
		return err
	}
	return checkTime("the time of the request", r.CreatedAt)
}

const requestColumns = "id, mirror, type, package, version, reason, requester_id, requested_by, block_code, " +
	"ifnull(block_until, 0), created_at, state, ifnull(decided_by, ''), ifnull(decided_at, 0), " +
	"ifnull(rejection_reason, ''), ifnull(exemption_id, 0)"

// AddExemptionRequest records r as an open request and returns it with its id. The schema refuses a second open
// request of the same user for the same version on the mirror.
func (a *Agreed) AddExemptionRequest(ctx context.Context, r ExemptionRequest) (ExemptionRequest, error) {
	if err := r.check(); err != nil {
		return ExemptionRequest{}, err
	}
	var until any
	if !r.BlockUntil.IsZero() {
		until = micros(r.BlockUntil)
	}
	res, err := a.tx.ExecContext(ctx, "INSERT INTO exemption_requests (mirror, type, package, version, reason, "+
		"requester_id, requested_by, block_code, block_until, created_at, state) "+
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')", r.Mirror, r.Type, r.Package, r.Version, r.Reason,
		r.RequesterID, r.RequestedBy, r.BlockCode, until, micros(r.CreatedAt))
	if err == nil {
		r.ID, err = res.LastInsertId()
	}
	if err != nil {
		return ExemptionRequest{}, fmt.Errorf("record a request: %w", err)
	}
	r.State, r.CreatedAt = RequestOpen, fromMicros(micros(r.CreatedAt))
	if !r.BlockUntil.IsZero() {
		r.BlockUntil = fromMicros(micros(r.BlockUntil))
	}
	return r, nil
}

// DecideExemptionRequest records the decision of the open request r.ID: r.State, r.DecidedBy, r.DecidedAt, and
// r.RejectionReason or r.ExemptionID. It returns an error that wraps ErrNotFound when no open request has the id.
func (a *Agreed) DecideExemptionRequest(ctx context.Context, r ExemptionRequest) error {
	switch {
	case r.State == RequestOpen || r.DecidedBy == "":
		return errors.New("a decision needs its state and the actor that decided")
	case r.State == RequestRejected && r.RejectionReason == "":
		return errors.New("a rejection needs its reason")
	case r.State == RequestApproved && r.ExemptionID < 1:
		return errors.New("an approval needs the exemption it granted")
	}
	if err := checkTime("the time of the decision", r.DecidedAt); err != nil {
		return err
	}
	var reason, exemption any
	if r.RejectionReason != "" {
		reason = r.RejectionReason
	}
	if r.ExemptionID != 0 {
		exemption = r.ExemptionID
	}
	res, err := a.tx.ExecContext(ctx, "UPDATE exemption_requests SET state = ?, decided_by = ?, decided_at = ?, "+
		"rejection_reason = ?, exemption_id = ? WHERE id = ? AND state = 'open'", r.State, r.DecidedBy,
		micros(r.DecidedAt), reason, exemption, r.ID)
	if err != nil {
		return fmt.Errorf("decide request %d: %w", r.ID, err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("decide request %d: %w", r.ID, errors.Join(err, ErrNotFound))
	}
	return nil
}

// ExemptionRequest returns the request id in the transaction of a, or an error that wraps ErrNotFound.
func (a *Agreed) ExemptionRequest(ctx context.Context, id int64) (ExemptionRequest, error) {
	return readRequest(ctx, a.tx, id)
}

// OpenExemptionRequest returns the open request of the user for the version on the mirror, if there is one.
func (a *Agreed) OpenExemptionRequest(ctx context.Context, requester int64, mirror, pkg, version string) (
	ExemptionRequest, bool, error) {
	r, err := scanRequest(a.tx.QueryRowContext(ctx, "SELECT "+requestColumns+" FROM exemption_requests "+
		"WHERE requester_id = ? AND mirror = ? AND package = ? AND version = ? AND state = 'open'", requester,
		mirror, pkg, version))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ExemptionRequest{}, false, nil
	case err != nil:
		return ExemptionRequest{}, false, fmt.Errorf("read the open requests: %w", err)
	}
	return r, true, nil
}

// ExemptionRequest returns the request id, or an error that wraps ErrNotFound.
func (s *Store) ExemptionRequest(ctx context.Context, id int64) (ExemptionRequest, error) {
	return readRequest(ctx, s.db, id)
}

// ExemptionRequests returns the requests of the user requester, or of every user for 0, ordered by id.
func (s *Store) ExemptionRequests(ctx context.Context, requester int64) ([]ExemptionRequest, error) {
	query, args := "SELECT "+requestColumns+" FROM exemption_requests", []any{}
	if requester != 0 {
		query, args = query+" WHERE requester_id = ?", append(args, requester)
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY id", args...)
	if err != nil {
		return nil, fmt.Errorf("read the requests: %w", err)
	}
	defer rows.Close()
	var out []ExemptionRequest
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, fmt.Errorf("read the requests: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the requests: %w", err)
	}
	return out, nil
}

func readRequest(ctx context.Context, q queryer, id int64) (ExemptionRequest, error) {
	r, err := scanRequest(q.QueryRowContext(ctx, "SELECT "+requestColumns+" FROM exemption_requests WHERE id = ?",
		id))
	if errors.Is(err, sql.ErrNoRows) {
		return ExemptionRequest{}, fmt.Errorf("request %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return ExemptionRequest{}, fmt.Errorf("read request %d: %w", id, err)
	}
	return r, nil
}

func scanRequest(row interface{ Scan(...any) error }) (ExemptionRequest, error) {
	var r ExemptionRequest
	var until, created, decided int64
	if err := row.Scan(&r.ID, &r.Mirror, &r.Type, &r.Package, &r.Version, &r.Reason, &r.RequesterID,
		&r.RequestedBy, &r.BlockCode, &until, &created, &r.State, &r.DecidedBy, &decided, &r.RejectionReason,
		&r.ExemptionID); err != nil {
		return ExemptionRequest{}, err
	}
	r.CreatedAt = fromMicros(created)
	if until != 0 {
		r.BlockUntil = fromMicros(until)
	}
	if decided != 0 {
		r.DecidedAt = fromMicros(decided)
	}
	return r, nil
}
