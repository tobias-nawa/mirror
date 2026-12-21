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

// The schema refuses some values that the Go code passes on without a check of its own. These cases go through the
// exported methods, so a refusal of the schema reaches the caller as an error and the write leaves nothing behind.
func TestSchemaRefusalsReachTheCaller(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	id := createUser(t, s, localUser("alice", "developer"))
	if err := write(s, func(ctx context.Context, a *Agreed) error {
		_, err := a.AddExemption(ctx, sampleExemption("16.5.2"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	before := s.EntryChanges()
	cases := []struct {
		name, want string
		op         func(context.Context, *Agreed) error
	}{
		{"unknown role", "store the role of user", func(ctx context.Context, a *Agreed) error {
			return a.SetUserRole(ctx, id, "owner")
		}},
		{"quarantine mark of an unknown package type", "store the quarantine mark", func(ctx context.Context,
			a *Agreed) error {
			_, err := a.PutQuarantineMark(ctx, QuarantineMark{SHA256: [32]byte{1}, Type: "tarball", Package: "p",
				Version: "1", Report: "MAL-1", MarkedAt: grantAt})
			return err
		}},
		{"second active exemption", "grant an exemption", func(ctx context.Context, a *Agreed) error {
			e := sampleExemption("16.5.2")
			e.ApprovedAt = grantAt.Add(time.Hour)
			e.Expires = e.ApprovedAt.Add(time.Hour)
			_, err := a.AddExemption(ctx, e)
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := write(s, tc.op)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one that says %q", err, tc.want)
			}
		})
	}
	if u, err := s.User(ctx, id); err != nil || u.Role != "developer" {
		t.Errorf("user after the refused role: %+v, %v", u, err)
	}
	if _, err := s.QuarantineMark(ctx, [32]byte{1}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused quarantine mark was stored: %v", err)
	}
	if list, err := s.Exemptions(ctx, ""); err != nil || len(list) != 1 {
		t.Errorf("exemptions after the refused grant: %+v, %v", list, err)
	}
	if got := s.EntryChanges(); got != before {
		t.Errorf("the refused grant counted a change of the policy: %d, want %d", got, before)
	}
}

// An approved request names the exemption it granted, is no longer open, and takes no second decision.
func TestExemptionRequestApproved(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	var req ExemptionRequest
	var granted Exemption
	err := write(s, func(ctx context.Context, a *Agreed) (err error) {
		if req, err = a.AddExemptionRequest(ctx, sampleRequest("16.5.2")); err != nil {
			return err
		}
		e := sampleExemption("16.5.2")
		e.RequestID = req.ID
		if granted, err = a.AddExemption(ctx, e); err != nil {
			return err
		}
		d := req
		d.State, d.DecidedBy, d.DecidedAt, d.ExemptionID = RequestApproved, "user:1", grantAt, granted.ID
		return a.DecideExemptionRequest(ctx, d)
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.ExemptionRequest(ctx, req.ID)
	if err != nil || got.State != RequestApproved || got.ExemptionID != granted.ID || got.RejectionReason != "" ||
		got.DecidedBy != "user:1" || !got.DecidedAt.Equal(grantAt) {
		t.Errorf("approved request = %+v, %v", got, err)
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		if _, ok, err := a.OpenExemptionRequest(ctx, req.RequesterID, "npm-main", "next", "16.5.2"); ok || err != nil {
			t.Errorf("an approved request is open: %v", err)
		}
		again := got
		again.State, again.DecidedBy, again.RejectionReason, again.ExemptionID = RequestRejected, "user:1", "late", 0
		return a.DecideExemptionRequest(ctx, again)
	})
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("a second decision of an approved request: %v", err)
	}
}

// Only names that backupPath writes count as backups, so a prune never removes another file of the folder.
func TestParseBackupName(t *testing.T) {
	t.Parallel()
	const stamp = "20261201T000000.000000000Z"
	tests := []struct {
		name    string
		version int
		ok      bool
	}{
		{"mirror.db.schema-3." + stamp + ".backup", 3, true},
		{"mirror.db.schema-1073741824." + stamp + ".backup", 1 << 30, true},
		{"mirror.db.schema-1073741825." + stamp + ".backup", 0, false},
		{"mirror.db.schema-3." + stamp + ".backup.tmp", 0, false},
		{"mirror.db.schema-3." + stamp, 0, false},
		{"mirror.db.schema-3.backup", 0, false},
		{"mirror.db.schema-.backup", 0, false},
		{"mirror.db.schema--3." + stamp + ".backup", 0, false},
		{"mirror.db.schema-3.2026-12-01.backup", 0, false},
		{"other.db.schema-3." + stamp + ".backup", 0, false},
	}
	for _, tt := range tests {
		got, ok := parseBackupName("mirror.db", tt.name)
		if ok != tt.ok || ok && (got.version != tt.version || got.name != tt.name) {
			t.Errorf("parseBackupName(%q) = %+v, %v; want version %d, %v", tt.name, got, ok, tt.version, tt.ok)
		}
	}
}
