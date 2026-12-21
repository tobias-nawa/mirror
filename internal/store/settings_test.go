// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func agreed(s *Store, fn func(context.Context, *Agreed) error) error {
	ctx := context.Background()
	return s.WriteAgreed(ctx, func(a *Agreed) error { return fn(ctx, a) })
}

func TestStoredSettings(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cooldown := Setting{Key: "policy.cooldown", Value: `"5d"`, Reason: "slow team", Owner: "platform",
		ChangedBy: "alice", ChangedAt: at}
	mode := Setting{Key: "cache.mode", Value: `"keep"`, ChangedBy: "bob", ChangedAt: at}
	err := agreed(s, func(ctx context.Context, a *Agreed) error {
		return errors.Join(a.SetSetting(ctx, cooldown), a.SetSetting(ctx, mode))
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Setting(ctx, "policy.cooldown")
	if err != nil || got != cooldown {
		t.Fatalf("Setting: %+v, %v; want %+v", got, err, cooldown)
	}

	// A new value replaces the old one, with its own reason and actor.
	changed := Setting{Key: "policy.cooldown", Value: `"7d"`, Reason: "default", Owner: "security",
		ChangedBy: "carol", ChangedAt: at.Add(time.Hour)}
	if err := agreed(s, func(ctx context.Context, a *Agreed) error { return a.SetSetting(ctx, changed) }); err != nil {
		t.Fatal(err)
	}
	all, err := s.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Setting{mode, changed}; !reflect.DeepEqual(all, want) {
		t.Errorf("Settings: %+v, want %+v", all, want)
	}

	if err := agreed(s, func(ctx context.Context, a *Agreed) error {
		return a.DeleteSetting(ctx, "policy.cooldown")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Setting(ctx, "policy.cooldown"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Setting after the delete: %v, want ErrNotFound", err)
	}
	err = agreed(s, func(ctx context.Context, a *Agreed) error { return a.DeleteSetting(ctx, "policy.cooldown") })
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("a second delete: %v, want ErrNotFound", err)
	}
}

func TestSettingsEmpty(t *testing.T) {
	s := newStore(t)
	all, err := s.Settings(context.Background())
	if err != nil || len(all) != 0 {
		t.Fatalf("Settings of a new database: %v, %v", all, err)
	}
}

func TestSettingRefusesInput(t *testing.T) {
	s := newStore(t)
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		set  Setting
		want string
	}{
		{"no key", Setting{ChangedBy: "alice", ChangedAt: at}, "needs a key"},
		{"no actor", Setting{Key: "cache.mode", ChangedAt: at}, "changed it is missing"},
		{"no time", Setting{Key: "cache.mode", ChangedBy: "alice"}, "time of the change is missing"},
		{"far future", Setting{Key: "cache.mode", ChangedBy: "alice", ChangedAt: at.AddDate(10000, 0, 0)},
			"years 1 to 9999"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := agreed(s, func(ctx context.Context, a *Agreed) error { return a.SetSetting(ctx, c.set) })
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("SetSetting: %v, want an error with %q", err, c.want)
			}
		})
	}
	if all, err := s.Settings(context.Background()); err != nil || len(all) != 0 {
		t.Errorf("a refused setting was stored: %v, %v", all, err)
	}
}

// TestSettingsOnAClosedStore covers the errors of a database that cannot be read.
func TestSettingsOnAClosedStore(t *testing.T) {
	s, _ := rawStore(t)
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.Setting(ctx, "cache.mode"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Setting: %v", err)
	}
	if _, err := s.Settings(ctx); err == nil {
		t.Error("Settings passed")
	}
	if _, err := s.HashRecord(ctx, sampleRecord().HashKey); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("HashRecord: %v", err)
	}
	if err := s.WriteAgreed(ctx, func(*Agreed) error { return nil }); err == nil {
		t.Error("WriteAgreed passed")
	}
}

// TestSettingMirrorType: a setting of a mirror keeps the package type of its mirror, and every other setting has
// none; the store and the schema both refuse a row that breaks it.
func TestSettingMirrorType(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	set := Setting{Key: "mirrors.npm-main.cache.max_unused", Value: `"3d"`, ChangedBy: "alice", ChangedAt: at,
		MirrorType: "npm"}
	if err := agreed(s, func(ctx context.Context, a *Agreed) error { return a.SetSetting(ctx, set) }); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Setting(ctx, set.Key); err != nil || got.MirrorType != "npm" {
		t.Errorf("Setting: %+v, %v", got, err)
	}
	for _, bad := range []Setting{
		{Key: "mirrors.npm-main.cache.mode", Value: `"keep"`, ChangedBy: "alice", ChangedAt: at},
		{Key: "cache.mode", Value: `"keep"`, ChangedBy: "alice", ChangedAt: at, MirrorType: "npm"},
	} {
		if err := agreed(s, func(ctx context.Context, a *Agreed) error { return a.SetSetting(ctx, bad) }); err == nil {
			t.Errorf("stored %+v", bad)
		}
	}
	for _, q := range []string{
		"INSERT INTO settings VALUES ('mirrors.a.cache.mode', 'on', '', '', 'alice', 1, NULL)",
		"INSERT INTO settings VALUES ('cache.mode', 'on', '', '', 'alice', 1, 'npm')",
		"INSERT INTO settings VALUES ('mirrors.a.cache.mode', 'on', '', '', 'alice', 1, 'deb')",
		"UPDATE settings SET mirror_type = NULL",
	} {
		if _, err := s.db.writable.ExecContext(ctx, q); err == nil {
			t.Errorf("the schema took %s", q)
		}
	}
}
