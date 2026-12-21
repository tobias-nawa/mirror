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

func TestSettingsUnderAPrefix(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	keys := []string{"mirrors.npm-main.type", "mirrors.npm-main.policy.cooldown", "mirrors.npm-main2.type",
		"mirrors.npm_main.type", "policy.cooldown"}
	err := agreed(s, func(ctx context.Context, a *Agreed) error {
		for _, k := range keys {
			typ := ""
			if strings.HasPrefix(k, "mirrors.") {
				typ = "npm"
			}
			if err := a.SetSetting(ctx, Setting{Key: k, Value: `"x"`, ChangedBy: "alice", ChangedAt: at,
				MirrorType: typ}); err != nil {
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

// fillMirror writes one row of each kind that belongs to the mirror name, and returns the ids of the entries.
func fillMirror(ctx context.Context, a *Agreed, name, sha string) error {
	for _, list := range []EntryList{DenyEntries, AllowEntries} {
		if _, err := a.AddPolicyEntry(ctx, list, PolicyEntry{Level: LevelMirror, Scope: name, Type: "npm",
			Package: "left-pad", Reason: "r", CreatedBy: "token:t", CreatedAt: grantAt}); err != nil {
			return err
		}
	}
	e := sampleExemption("1.0.0")
	e.Mirror = name
	if _, err := a.AddExemption(ctx, e); err != nil {
		return err
	}
	r := sampleRequest("2.0.0")
	r.Mirror = name
	if _, err := a.AddExemptionRequest(ctx, r); err != nil {
		return err
	}
	for _, q := range []string{
		"INSERT INTO malware_releases (mirror, type, package, version, owner, reason, expires_at, released_by, " +
			"released_at, reports) VALUES (?, 'npm', 'p', '1', 'o', 'r', 2, 'token:t', 1, '[\"MAL-1\"]')",
		"INSERT INTO pins (mirror, type, package, pinned_by, pinned_at) VALUES (?, 'npm', 'p', 'token:t', 1)",
		"INSERT OR IGNORE INTO blobs (sha256, size, state, stored_at) VALUES ('" + sha + "', 1, 'present', 1)",
		"INSERT INTO blob_uses (mirror, sha256, used_since, last_served_at) VALUES (?, '" + sha + "', 1, 1)",
	} {
		args := []any{name}
		if strings.Contains(q, "INTO blobs") {
			args = nil
		}
		if _, err := a.tx.ExecContext(ctx, q, args...); err != nil {
			return err
		}
	}
	return nil
}

// TestRemoveMirror: the removal takes every row of the mirror and nothing of another, closes the open request,
// and revokes a pull token only when the mirror was its last.
func TestRemoveMirror(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	sha := strings.Repeat("ab", 32)
	only, both, done := sampleToken("only", 0, "pull", "pull"), sampleToken("both", 0, "pull", "pull"),
		sampleToken("done", 0, "pull", "pull")
	only.Mirrors, both.Mirrors, done.Mirrors = []string{"gone"}, []string{"gone", "kept"}, []string{"gone"}
	before := s.EntryChanges()
	var r MirrorRemoval
	err := write(s, func(ctx context.Context, a *Agreed) error {
		for _, tk := range []Token{only, both, done} {
			if err := a.CreateToken(ctx, tk); err != nil {
				return err
			}
		}
		err := errors.Join(a.RevokeToken(ctx, "done", created.Add(time.Hour)), fillMirror(ctx, a, "gone", sha),
			fillMirror(ctx, a, "kept", sha))
		if err == nil {
			r, err = a.RemoveMirror(ctx, "gone", "token:t", grantAt.Add(time.Hour))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.DenyEntries) != 1 || len(r.AllowEntries) != 1 || len(r.Exemptions) != 1 || len(r.ClosedRequests) != 1 ||
		len(r.MalwareReleases) != 1 || len(r.Pins) != 1 || r.BlobUses != 1 || r.TokenLimits != 3 ||
		!reflect.DeepEqual(r.RevokedTokens, []string{"only"}) {
		t.Errorf("removal %+v", r)
	}
	if s.EntryChanges() <= before {
		t.Error("the removal of entries did not count as a change of the policy")
	}
	checkRemoved(t, s, ctx)
}

func TestRemoveMirrorRefusesABadTime(t *testing.T) {
	err := write(newStore(t), func(ctx context.Context, a *Agreed) error {
		_, err := a.RemoveMirror(ctx, "kept", "token:t", time.Time{}.AddDate(-1, 0, 0))
		return err
	})
	if err == nil {
		t.Error("a removal in the year 0 passed")
	}
}

// checkRemoved checks the rows that TestRemoveMirror leaves: those of kept, and the tokens.
func checkRemoved(t *testing.T, s *Store, ctx context.Context) {
	t.Helper()
	for _, c := range []struct {
		query string
		want  int
	}{
		{"SELECT count(*) FROM deny_entries WHERE scope = 'kept'", 1},
		{"SELECT count(*) FROM deny_entries WHERE scope = 'gone'", 0},
		{"SELECT count(*) FROM exemptions", 1},
		{"SELECT count(*) FROM exemption_requests WHERE state = 'closed' AND mirror = 'gone'", 1},
		{"SELECT count(*) FROM exemption_requests WHERE state = 'open'", 1},
		{"SELECT count(*) FROM malware_releases", 1},
		{"SELECT count(*) FROM pins", 1},
		{"SELECT count(*) FROM blob_uses", 1},
		{"SELECT count(*) FROM token_mirrors", 1},
	} {
		var n int
		if err := s.db.writable.QueryRowContext(ctx, c.query).Scan(&n); err != nil || n != c.want {
			t.Errorf("%s = %d, %v; want %d", c.query, n, err, c.want)
		}
	}
	for id, revoked := range map[string]bool{"only": true, "both": false, "done": true} {
		tk, err := s.Token(ctx, id)
		if err != nil || tk.RevokedAt.IsZero() == revoked {
			t.Errorf("token %s: revoked at %v, %v", id, tk.RevokedAt, err)
		}
	}
	// The schema keeps the last limit of a token that works.
	if _, err := s.db.writable.Exec("DELETE FROM token_mirrors WHERE token_id = 'both'"); err == nil ||
		!strings.Contains(err.Error(), "last mirror") {
		t.Errorf("the last limit of a working token went: %v", err)
	}
}
