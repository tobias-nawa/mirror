// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func exemptionConstraintCases() []struct{ name, stmt, want string } {
	const ex = "INSERT INTO exemptions (mirror, type, package, version, owner, reason, expires_at, requested_by, " +
		"approved_by, approved_at) VALUES "
	const req = "INSERT INTO exemption_requests (mirror, type, package, version, reason, requester_id, " +
		"requested_by, block_code, block_until, created_at, state) VALUES "
	return []struct{ name, stmt, want string }{
		{"exemption that ends before its approval", ex + "('npm-main', 'npm', 'a', '1', 'o', 'r', 1, 'bob', " +
			"'alice', 1)", "CHECK"},
		{"second active exemption", ex + "('npm-main', 'npm', 'left-pad', '1.3.1', 'o', 'r', 200, 'bob', 'alice', " +
			"2)", "never granted twice"},
		{"exemption without a package type", ex + "('npm-main', '', 'a', '1', 'o', 'r', 9, 'bob', 'alice', 1)",
			"exemption_has_package_type"},
		{"exemption for a prefix", ex + "('npm-main', 'npm', 'a*', '1', 'o', 'r', 9, 'bob', 'alice', 1)", "CHECK"},
		{"longer exemption", "UPDATE exemptions SET expires_at = 101", "only gets an earlier expiry"},
		{"exemption of another version", "UPDATE exemptions SET version = '9', expires_at = 50", "earlier expiry"},
		{"long owner", ex + "('npm-main', 'npm', 'b', '1', '" + strings.Repeat("o", 4097) + "', 'r', 9, 'bob', " +
			"'alice', 1)", "longer than the API allows"},
		{"second open request", req + "('npm-main', 'npm', 'next', '16.5.2', 'again', 2, 'token:t3', " +
			"'cooldown-active', 50, 2, 'open')", "UNIQUE"},
		{"request that starts decided", req + "('npm-main', 'npm', 'vite', '1', 'r', 2, 'token:t3', " +
			"'publish-time-missing', NULL, 2, 'approved')", "starts open"},
		{"request for another block", req + "('npm-main', 'npm', 'vite', '1', 'r', 2, 'token:t3', 'deny-list', " +
			"NULL, 2, 'open')", "CHECK"},
		{"request in the cooldown without its end", req + "('npm-main', 'npm', 'vite', '1', 'r', 2, 'token:t3', " +
			"'cooldown-active', NULL, 2, 'open')", "CHECK"},
		{"approval without an exemption", "UPDATE exemption_requests SET state = 'approved', decided_by = 'user:1', " +
			"decided_at = 3", "CHECK"},
		{"rejection without a reason", "UPDATE exemption_requests SET state = 'rejected', decided_by = 'user:1', " +
			"decided_at = 3", "CHECK"},
		{"request of another version", "UPDATE exemption_requests SET version = '9'", "decided once"},
		{"request deleted", "DELETE FROM exemption_requests", "never deleted"},
		{"long rejection", "UPDATE exemption_requests SET state = 'rejected', decided_by = 'user:1', " +
			"decided_at = 3, rejection_reason = '" + strings.Repeat("r", 4097) + "'", "longer than the API allows"},
	}
}

var grantAt = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func sampleExemption(version string) Exemption {
	return Exemption{Mirror: "npm-main", Type: "npm", Package: "next", Version: version, Owner: "carol",
		Reason: "release", Expires: grantAt.Add(6 * time.Hour), RequestedBy: "token:1111222233334444",
		ApprovedBy: "token:5555666677778888", ApprovedAt: grantAt}
}

// addTwo adds an exemption for 16.5.2 and one for 16.5.3 with a request.
func addTwo(t *testing.T, s *Store) (first, second Exemption) {
	t.Helper()
	err := write(s, func(ctx context.Context, a *Agreed) (err error) {
		if first, err = a.AddExemption(ctx, sampleExemption("16.5.2")); err != nil {
			return err
		}
		e := sampleExemption("16.5.3")
		e.RequestID = 7
		second, err = a.AddExemption(ctx, e)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return first, second
}

func TestExemptionRoundTrip(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	first, _ := addTwo(t, s)
	before := s.EntryChanges()
	if got, err := s.Exemption(context.Background(), first.ID); err != nil || got != first {
		t.Errorf("Exemption = %+v, %v; want %+v", got, err, first)
	}
	shorter := grantAt.Add(time.Hour)
	if err := write(s, func(ctx context.Context, a *Agreed) error {
		return a.ShortenExemption(ctx, first.ID, shorter)
	}); err != nil || s.EntryChanges() != before+1 {
		t.Fatalf("shorten: %v, count %d", err, s.EntryChanges())
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error {
		return a.ShortenExemption(ctx, first.ID, shorter.Add(time.Minute))
	}); err == nil {
		t.Error("a later expiry was stored")
	}
	list, err := s.Exemptions(context.Background(), "npm-main")
	if err != nil || len(list) != 2 || !list[0].Expires.Equal(shorter) {
		t.Errorf("Exemptions = %+v, %v", list, err)
	}
}

// TestExemptionRemoved: a revoked exemption is gone, and a new one never gets its id.
func TestExemptionRemoved(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	_, second := addTwo(t, s)
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.RemoveExemption(ctx, second.ID) }); err != nil {
		t.Fatal(err)
	}
	if all, err := s.Exemptions(context.Background(), ""); err != nil || len(all) != 1 {
		t.Errorf("every exemption: %+v, %v", all, err)
	}
	var third Exemption
	err := write(s, func(ctx context.Context, a *Agreed) (err error) {
		if _, err := a.Exemption(ctx, second.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("a revoked exemption: %v", err)
		}
		if rows, err := a.Exemptions(ctx, "other"); err != nil || len(rows) != 0 {
			t.Errorf("exemptions of another mirror: %v, %v", rows, err)
		}
		third, err = a.AddExemption(ctx, sampleExemption("16.5.3"))
		return err
	})
	if err != nil || third.ID <= second.ID {
		t.Errorf("a new exemption got id %d after %d: %v", third.ID, second.ID, err)
	}
}

func TestExemptionRefusals(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	cases := map[string]func(*Exemption){
		"no owner":      func(e *Exemption) { e.Owner = "" },
		"no approver":   func(e *Exemption) { e.ApprovedBy = "" },
		"ends at once":  func(e *Exemption) { e.Expires = e.ApprovedAt },
		"year 10000":    func(e *Exemption) { e.Expires = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
		"approved in 0": func(e *Exemption) { e.ApprovedAt = time.Time{}.Add(-time.Hour) },
	}
	for name, change := range cases {
		e := sampleExemption("1.0.0")
		change(&e)
		if err := write(s, func(ctx context.Context, a *Agreed) error {
			_, err := a.AddExemption(ctx, e)
			return err
		}); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	err := write(s, func(ctx context.Context, a *Agreed) error {
		for _, err := range []error{a.ShortenExemption(ctx, 99, grantAt), a.RemoveExemption(ctx, 99)} {
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("a change of no exemption: %v", err)
			}
		}
		if err := a.ShortenExemption(ctx, 99, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
			t.Error("an expiry in the year 10000")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exemptions(context.Background(), ""); err == nil {
		t.Error("a read of a closed database")
	}
	if _, err := s.Exemption(context.Background(), 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a read of a closed database: %v", err)
	}
}

func sampleRequest(version string) ExemptionRequest {
	return ExemptionRequest{Mirror: "npm-main", Type: "npm", Package: "next", Version: version, Reason: "release",
		RequesterID: 2, RequestedBy: "token:1111222233334444", BlockCode: "cooldown-active",
		BlockUntil: grantAt.Add(3 * time.Hour), CreatedAt: grantAt}
}

func TestExemptionRequestRoundTrip(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	var open, missing ExemptionRequest
	err := write(s, func(ctx context.Context, a *Agreed) (err error) {
		if open, err = a.AddExemptionRequest(ctx, sampleRequest("16.5.2")); err != nil {
			return err
		}
		r := sampleRequest("16.5.3")
		r.BlockCode, r.BlockUntil, r.RequesterID = "publish-time-missing", time.Time{}, 3
		missing, err = a.AddExemptionRequest(ctx, r)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.ExemptionRequest(ctx, missing.ID); err != nil || got != missing {
		t.Errorf("ExemptionRequest = %+v, %v; want %+v", got, err, missing)
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		if _, err := a.AddExemptionRequest(ctx, sampleRequest("16.5.2")); err == nil {
			t.Error("a second open request")
		}
		got, ok, err := a.OpenExemptionRequest(ctx, 2, "npm-main", "next", "16.5.2")
		if err != nil || !ok || got.ID != open.ID {
			t.Errorf("OpenExemptionRequest = %+v, %v, %v", got, ok, err)
		}
		decided := open
		decided.State, decided.DecidedBy, decided.DecidedAt, decided.RejectionReason = RequestRejected, "user:1",
			grantAt.Add(time.Minute), "no fix in it"
		return a.DecideExemptionRequest(ctx, decided)
	})
	if err != nil {
		t.Fatal(err)
	}
	decidedOnce(t, s, open)
	mine, err := s.ExemptionRequests(ctx, 2)
	all, errAll := s.ExemptionRequests(ctx, 0)
	if err != nil || errAll != nil || len(mine) != 2 || len(all) != 3 {
		t.Errorf("ExemptionRequests = %d, %d: %v, %v", len(mine), len(all), err, errAll)
	}
}

// decidedOnce checks the rejected request open: it is no longer open, takes no second decision, and lets its user
// ask again.
func decidedOnce(t *testing.T, s *Store, open ExemptionRequest) {
	t.Helper()
	err := write(s, func(ctx context.Context, a *Agreed) error {
		if _, ok, err := a.OpenExemptionRequest(ctx, 2, "npm-main", "next", "16.5.2"); ok || err != nil {
			t.Errorf("a decided request is open: %v", err)
		}
		again := open
		again.State, again.DecidedBy, again.DecidedAt = RequestWithdrawn, "token:1111222233334444", grantAt
		if err := a.DecideExemptionRequest(ctx, again); !errors.Is(err, ErrNotFound) {
			t.Errorf("a second decision: %v", err)
		}
		got, err := a.ExemptionRequest(ctx, open.ID)
		if err != nil || got.State != RequestRejected || got.RejectionReason != "no fix in it" || got.DecidedAt.IsZero() {
			t.Errorf("decided request %+v, %v", got, err)
		}
		_, err = a.AddExemptionRequest(ctx, sampleRequest("16.5.2"))
		return err
	})
	if err != nil {
		t.Fatalf("a new request after the decision: %v", err)
	}
}

func TestExemptionRequestRefusals(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	for name, change := range map[string]func(*ExemptionRequest){
		"no reason":         func(r *ExemptionRequest) { r.Reason = "" },
		"no requester":      func(r *ExemptionRequest) { r.RequesterID = 0 },
		"cooldown, no end":  func(r *ExemptionRequest) { r.BlockUntil = time.Time{} },
		"end in year 10000": func(r *ExemptionRequest) { r.BlockUntil = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
		"asked in year 0":   func(r *ExemptionRequest) { r.CreatedAt = time.Time{}.Add(-time.Hour) },
	} {
		r := sampleRequest("1.0.0")
		change(&r)
		if err := write(s, func(ctx context.Context, a *Agreed) error {
			_, err := a.AddExemptionRequest(ctx, r)
			return err
		}); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	for name, d := range map[string]ExemptionRequest{
		"still open":            {ID: 1, State: RequestOpen, DecidedBy: "user:1", DecidedAt: grantAt},
		"no decider":            {ID: 1, State: RequestWithdrawn, DecidedAt: grantAt},
		"rejection, no reason":  {ID: 1, State: RequestRejected, DecidedBy: "user:1", DecidedAt: grantAt},
		"approval, no grant":    {ID: 1, State: RequestApproved, DecidedBy: "user:1", DecidedAt: grantAt},
		"decided in year 10000": {ID: 1, State: RequestWithdrawn, DecidedBy: "user:1", DecidedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
	} {
		if err := write(s, func(ctx context.Context, a *Agreed) error {
			return a.DecideExemptionRequest(ctx, d)
		}); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	if _, err := s.ExemptionRequest(context.Background(), 5); !errors.Is(err, ErrNotFound) {
		t.Errorf("no request: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExemptionRequests(context.Background(), 0); err == nil {
		t.Error("a read of a closed database")
	}
	if _, err := s.ExemptionRequest(context.Background(), 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a read of a closed database: %v", err)
	}
}

// TestExemptionRequestClosed: an open request whose block ended is stored as closed by system, with no exemption
// and no rejection reason, and no longer counts as open.
func TestExemptionRequestClosed(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	err := write(s, func(ctx context.Context, a *Agreed) error {
		r, err := a.AddExemptionRequest(ctx, sampleRequest("1.0.0"))
		if err != nil {
			return err
		}
		r.State, r.DecidedBy, r.DecidedAt = RequestClosed, "system", r.BlockUntil
		if err := a.DecideExemptionRequest(ctx, r); err != nil {
			return err
		}
		if _, ok, err := a.OpenExemptionRequest(ctx, 2, "npm-main", "next", "1.0.0"); ok || err != nil {
			t.Errorf("a closed request is open: %v", err)
		}
		_, err = a.AddExemptionRequest(ctx, sampleRequest("1.0.0"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
