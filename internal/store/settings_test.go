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

func TestSettingsUnderAPrefix(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	keys := []string{"mirrors.npm-main.type", "mirrors.npm-main.policy.cooldown", "mirrors.npm-main2.type",
		"mirrors.npm_main.type", "policy.cooldown"}
	err := agreed(s, func(ctx context.Context, a *Agreed) error {
		for _, k := range keys {
			if err := a.SetSetting(ctx, Setting{Key: k, Value: `"x"`, ChangedBy: "alice", ChangedAt: at}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	keysOf := func(list []Setting) string {
		var out []string
		for _, st := range list {
			out = append(out, st.Key)
		}
		return strings.Join(out, " ")
	}
	// The prefix is compared byte for byte: "_" is no wildcard, and npm-main2 is not under "mirrors.npm-main.".
	got, err := s.SettingsUnder(ctx, "mirrors.npm-main.")
	if want := "mirrors.npm-main.policy.cooldown mirrors.npm-main.type"; err != nil || keysOf(got) != want {
		t.Fatalf("SettingsUnder: %q, %v; want %q", keysOf(got), err, want)
	}
	var n int64
	err = agreed(s, func(ctx context.Context, a *Agreed) error {
		inTx, err := a.SettingsUnder(ctx, "mirrors.npm-main.")
		if err != nil || len(inTx) != 2 {
			return errors.Join(err, errors.New("the transaction reads another set"))
		}
		n, err = a.DeleteSettingsUnder(ctx, "mirrors.npm-main.")
		return err
	})
	if err != nil || n != 2 {
		t.Fatalf("DeleteSettingsUnder: %d, %v", n, err)
	}
	all, err := s.Settings(ctx)
	if want := "mirrors.npm-main2.type mirrors.npm_main.type policy.cooldown"; err != nil || keysOf(all) != want {
		t.Errorf("left: %q, %v; want %q", keysOf(all), err, want)
	}
}

func TestSettingsUnderRefusesAnEmptyPrefix(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if _, err := s.SettingsUnder(ctx, ""); err == nil {
		t.Error("SettingsUnder with an empty prefix: no error")
	}
	err := agreed(s, func(ctx context.Context, a *Agreed) error {
		_, err := a.DeleteSettingsUnder(ctx, "")
		return err
	})
	if err == nil {
		t.Error("DeleteSettingsUnder with an empty prefix: no error")
	}
}

func TestSettingsUnderAClosedStore(t *testing.T) {
	s := newStore(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SettingsUnder(context.Background(), "mirrors."); err == nil {
		t.Error("SettingsUnder on a closed store: no error")
	}
}
