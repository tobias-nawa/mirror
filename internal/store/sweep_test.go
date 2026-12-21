// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestTokenWritesAtomic checks that a token write that fails at any step leaves nothing behind: the next run finds
// the state from before, so it succeeds once and only once.
func TestTokenWritesAtomic(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	owner := createUser(t, s, localUser("alice", "developer"))
	tk := sampleToken("t1", owner, "pull", "pull")
	tk.Mirrors = []string{"npm", "pypi"}
	next := sampleToken("t2", owner, "pull", "pull")
	next.RotatedFrom = "t1"
	later := created.Add(time.Hour)
	for _, w := range []struct {
		name string
		fn   func(context.Context, *Agreed) error
	}{
		{"CreateToken", func(ctx context.Context, a *Agreed) error { return a.CreateToken(ctx, tk) }},
		{"CreateToken of the successor", func(ctx context.Context, a *Agreed) error { return a.CreateToken(ctx, next) }},
		// A second rotation or revocation is refused, so a failed run that wrote would make every later run fail.
		{"MarkRotated", func(ctx context.Context, a *Agreed) error { return a.MarkRotated(ctx, "t1", "t2", later) }},
		{"RevokeToken", func(ctx context.Context, a *Agreed) error { return a.RevokeToken(ctx, "t2", later) }},
		{"RevokeTokensOf", func(ctx context.Context, a *Agreed) error {
			_, err := a.RevokeTokensOf(ctx, owner, later)
			return err
		}},
	} {
		sweep(t, w.name, func(ctx context.Context) error {
			return s.WriteAgreed(ctx, func(a *Agreed) error { return w.fn(ctx, a) })
		})
	}
	sweep(t, "Tokens", func(ctx context.Context) error {
		all, err := s.Tokens(ctx)
		if err == nil && (len(all) != 2 || len(all[0].Mirrors) != 2 || all[0].ReplacedBy != "t2" ||
			all[1].RevokedAt.IsZero()) {
			t.Errorf("tokens after the sweeps: %+v", all)
		}
		return err
	})
	sweep(t, "Token", func(ctx context.Context) error { _, err := s.Token(ctx, "t1"); return err })
}

// TestUserReadsFail checks that the reads of users report a failing database.
func TestUserReadsFail(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	createUser(t, s, localUser("alice", "developer"))
	sweep(t, "Users", func(ctx context.Context) error { _, err := s.Users(ctx); return err })
	sweep(t, "UserByName", func(ctx context.Context) error { _, err := s.UserByName(ctx, "alice"); return err })
}

// TestSettingWritesAtomic checks the same for the settings.
func TestSettingWritesAtomic(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	set := Setting{Key: "policy.cooldown", Value: `"5d"`, ChangedBy: "alice", ChangedAt: created}
	sweep(t, "SetSetting", func(ctx context.Context) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error { return a.SetSetting(ctx, set) })
	})
	sweep(t, "Settings", func(ctx context.Context) error {
		all, err := s.Settings(ctx)
		if err == nil && len(all) != 1 {
			t.Errorf("settings after the sweep: %+v", all)
		}
		return err
	})
	sweep(t, "DeleteSetting", func(ctx context.Context) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error { return a.DeleteSetting(ctx, set.Key) })
	})
}

// TestAuditFails checks that an audit log write that fails leaves no entry behind, so the chain stays whole, and
// that the reads and the check of the chain report a failing database instead of a result.
func TestAuditFails(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	mixedAudit(t, s)
	sweep(t, "Append", func(ctx context.Context) error {
		return s.WriteAudit(ctx, func(w *AuditWriter) error {
			_, err := w.Append(ctx, sampleAudit(6))
			return err
		})
	})
	sweep(t, "VerifyAudit", func(ctx context.Context) error {
		c, err := s.VerifyAudit(ctx, AuditFilter{}, nil)
		if err == nil && (c.Checked != 7 || c.Break != nil) {
			t.Errorf("VerifyAudit after the sweep: %+v", c)
		}
		return err
	})
	heads, err := s.AuditHeads(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	sweep(t, "VerifyAudit with heads", func(ctx context.Context) error {
		_, err := s.VerifyAudit(ctx, AuditFilter{}, heads)
		return err
	})
	// A range that starts after the first entry also reads the entry before the range, for the link.
	entries, err := s.AuditEntries(context.Background(), AuditFilter{}, AuditPage{Oldest: true, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	sweep(t, "VerifyAudit of a range", func(ctx context.Context) error {
		c, err := s.VerifyAudit(ctx, AuditFilter{From: entries[2].Time}, nil)
		if err == nil && (c.Checked != 5 || c.Break != nil) {
			t.Errorf("VerifyAudit of a range: %+v", c)
		}
		return err
	})
	sweep(t, "AuditHeads", func(ctx context.Context) error { _, err := s.AuditHeads(ctx, 0); return err })
	sweep(t, "AuditKinds", func(ctx context.Context) error { _, err := s.AuditKinds(ctx); return err })
	sweep(t, "AuditEntries", func(ctx context.Context) error {
		_, err := s.AuditEntries(ctx, AuditFilter{}, AuditPage{Limit: 10})
		return err
	})
}

// TestCanceledCommit checks that a transaction whose context ends before the commit does not commit.
func TestCanceledCommit(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	err := s.WriteAgreed(ctx, func(a *Agreed) error {
		_, err := a.CreateUser(ctx, localUser("alice", "developer"))
		cancel()
		return err
	})
	if err == nil {
		t.Fatal("commit after the end of the context")
	}
	if _, err := s.UserByName(context.Background(), "alice"); err == nil {
		t.Error("the user of a canceled transaction was stored")
	}
}

// TestHashRecordWritesAtomic checks that a hash record write that fails leaves no record behind.
func TestHashRecordWritesAtomic(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	r := sampleRecord()
	sweep(t, "PutHashRecord", func(ctx context.Context) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error { return a.PutHashRecord(ctx, r) })
	})
	sweep(t, "HashRecord", func(ctx context.Context) error {
		got, err := s.HashRecord(ctx, r.HashKey)
		if err == nil && got.SHA256 != r.SHA256 {
			t.Errorf("HashRecord after the sweep: %+v", got)
		}
		return err
	})
}

// TestVerifyAuditCounts: the count of checked entries reaches the reader of progress, and ends at Checked.
func TestVerifyAuditCounts(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	mixedAudit(t, s)
	var progress atomic.Int64
	c, err := s.VerifyAuditCounting(context.Background(), AuditFilter{}, nil, &progress)
	if err != nil || c.Checked != 6 || progress.Load() != c.Checked {
		t.Errorf("%+v, %d, %v", c, progress.Load(), err)
	}
}
