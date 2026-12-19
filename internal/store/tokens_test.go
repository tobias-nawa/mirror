// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func sampleToken(id string, owner int64, kind string, scopes ...string) Token {
	return Token{ID: id, Kind: kind, Name: "ci-runner-1", OwnerID: owner, SecretSHA256: sha256.Sum256([]byte(id)),
		CreatedBy: "local:root", CreatedAt: created, ExpiresAt: created.Add(90 * 24 * time.Hour), Scopes: scopes}
}

func TestTokenRoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	owner := createUser(t, s, localUser("alice", "admin"))
	machine := sampleToken("m1", 0, "api", "status.read", "audit.read")
	personal := sampleToken("p1", owner, "pull", "pull")
	for _, tk := range []Token{machine, personal} {
		if err := write(s, func(ctx context.Context, a *Agreed) error { return a.CreateToken(ctx, tk) }); err != nil {
			t.Fatalf("CreateToken %s: %v", tk.ID, err)
		}
	}
	got, err := s.Token(ctx, "m1")
	if err != nil {
		t.Fatal(err)
	}
	machine.Scopes = []string{"audit.read", "status.read"}
	if !equalTokens(got, machine) {
		t.Errorf("Token = %+v, want %+v", got, machine)
	}
	all, err := s.Tokens(ctx)
	if err != nil || len(all) != 2 || all[0].ID != "m1" || all[1].OwnerID != owner {
		t.Errorf("Tokens = %+v, %v", all, err)
	}
	if _, err := s.Token(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown token: %v", err)
	}
}

func equalTokens(a, b Token) bool {
	return a.ID == b.ID && a.Kind == b.Kind && a.Name == b.Name && a.OwnerID == b.OwnerID &&
		a.SecretSHA256 == b.SecretSHA256 && a.CreatedBy == b.CreatedBy && a.CreatedAt.Equal(b.CreatedAt) &&
		a.ExpiresAt.Equal(b.ExpiresAt) && a.RevokedAt.Equal(b.RevokedAt) && a.RotatedFrom == b.RotatedFrom &&
		slices.Equal(a.Scopes, b.Scopes)
}

func TestTokenRevoke(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	tk := sampleToken("m1", 0, "api", "status.read")
	next := sampleToken("m2", 0, "api", "status.read")
	next.RotatedFrom = "m1"
	later := created.Add(time.Hour)
	err := write(s, func(ctx context.Context, a *Agreed) error {
		if err := a.CreateToken(ctx, tk); err != nil {
			return err
		}
		if err := a.CreateToken(ctx, next); err != nil {
			return err
		}
		if err := a.RevokeToken(ctx, "m1", later); err != nil {
			return err
		}
		// A time before the creation counts as the creation.
		return a.RevokeToken(ctx, "m2", created.Add(-time.Hour))
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Token(ctx, "m1")
	if err != nil || !got.RevokedAt.Equal(later) {
		t.Errorf("revoked at %v, %v; want %v", got.RevokedAt, err, later)
	}
	got, err = s.Token(ctx, "m2")
	if err != nil || !got.RevokedAt.Equal(created) || got.RotatedFrom != "m1" {
		t.Errorf("m2 = %+v, %v", got, err)
	}
	for _, c := range []struct {
		name, id string
		at       time.Time
		want     error
	}{
		{"twice", "m1", later, ErrRevoked},
		{"unknown", "m9", later, ErrNotFound},
	} {
		err := write(s, func(ctx context.Context, a *Agreed) error { return a.RevokeToken(ctx, c.id, c.at) })
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		return a.RevokeToken(ctx, "m1", time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC))
	})
	if err == nil || !strings.Contains(err.Error(), "year") {
		t.Errorf("revocation in the year 10000: %v", err)
	}
}

// TestTokenRefused checks the rules of the store and of the schema for a new token.
func TestTokenRefused(t *testing.T) {
	s := newStore(t)
	owner := createUser(t, s, localUser("alice", "admin"))
	if err := write(s, func(ctx context.Context, a *Agreed) error {
		return a.CreateToken(ctx, sampleToken("used", 0, "api", "status.read"))
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		tk   func() Token
		want string
	}{
		{"no id", func() Token { return sampleToken("", 0, "api", "status.read") }, "needs an id"},
		{"unknown kind", func() Token { return sampleToken("a", 0, "ssh", "status.read") }, "has kind"},
		{"no hash", func() Token { tk := sampleToken("a", 0, "api", "status.read"); tk.SecretSHA256 = [32]byte{}; return tk },
			"hash of the secret"},
		{"no creator", func() Token { tk := sampleToken("a", 0, "api", "status.read"); tk.CreatedBy = ""; return tk },
			"who created"},
		{"no scope", func() Token { return sampleToken("a", 0, "api") }, "no scope"},
		{"revoked", func() Token { tk := sampleToken("a", 0, "api", "status.read"); tk.RevokedAt = created; return tk },
			"not revoked"},
		{"expiry first", func() Token { tk := sampleToken("a", 0, "api", "status.read"); tk.ExpiresAt = created; return tk },
			"expiry"},
		{"year 10000", func() Token {
			tk := sampleToken("a", 0, "api", "status.read")
			tk.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
			return tk
		}, "year"},
		{"used id", func() Token { tk := sampleToken("used", 0, "api", "status.read"); tk.SecretSHA256[0]++; return tk },
			"never replaced"},
		{"machine approves", func() Token { return sampleToken("a", 0, "api", "exemptions.approve") }, "does not fit"},
		{"machine releases", func() Token { return sampleToken("a", 0, "api", "packages.release") }, "does not fit"},
		{"pull on API token", func() Token { return sampleToken("a", owner, "api", "pull") }, "does not fit"},
		{"token makes users", func() Token { return sampleToken("a", owner, "api", "users.write") }, "CHECK"},
		{"unknown owner", func() Token { return sampleToken("a", 99, "pull", "pull") }, "FOREIGN KEY"},
	} {
		err := write(s, func(ctx context.Context, a *Agreed) error { return a.CreateToken(ctx, c.tk()) })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	all, err := s.Tokens(context.Background())
	if err != nil || len(all) != 1 {
		t.Errorf("%d tokens after the refused ones, %v; want 1", len(all), err)
	}
}

func TestClosedStoreReads(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	mustClose(t, s)
	ctx := context.Background()
	for name, fn := range map[string]func() error{
		"Token":      func() error { _, err := s.Token(ctx, "a"); return err },
		"Tokens":     func() error { _, err := s.Tokens(ctx); return err },
		"User":       func() error { _, err := s.User(ctx, 1); return err },
		"Users":      func() error { _, err := s.Users(ctx); return err },
		"UserByName": func() error { _, err := s.UserByName(ctx, "a"); return err },
		"WriteAgreed": func() error {
			return write(s, func(context.Context, *Agreed) error { return nil })
		},
	} {
		if err := fn(); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s on a closed store: %v", name, err)
		}
	}
}
