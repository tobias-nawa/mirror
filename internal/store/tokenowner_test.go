// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestBreakGlassHoldsNoToken checks that the schema refuses a token that the break-glass admin owns or creates.
func TestBreakGlassHoldsNoToken(t *testing.T) {
	s := newStore(t)
	glass := createUser(t, s, User{Name: "glass", Role: "admin", Kind: UserBreakGlass, PasswordHash: "$g",
		CreatedAt: created})
	owned := sampleToken("t1", glass, "pull", "pull")
	made := sampleToken("t2", 0, "pull", "pull")
	made.CreatedBy = "user:" + strconv.FormatInt(glass, 10)
	for _, tk := range []Token{owned, made} {
		err := write(s, func(ctx context.Context, a *Agreed) error { return a.CreateToken(ctx, tk) })
		if err == nil || !strings.Contains(err.Error(), "break-glass") {
			t.Errorf("token %s: %v, want the break-glass refusal", tk.ID, err)
		}
	}
}

// TestRevokeTokensOf checks that RevokeTokensOf revokes every token of one user that is not revoked yet, and no
// other token.
func TestRevokeTokensOf(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	alice := createUser(t, s, localUser("alice", "developer"))
	bob := createUser(t, s, localUser("bob", "developer"))
	early, later := created.Add(time.Hour), created.Add(2*time.Hour)
	late := sampleToken("t3", alice, "pull", "pull")
	late.CreatedAt = later
	tokens := []Token{sampleToken("t1", alice, "pull", "pull"), sampleToken("t2", alice, "pull", "pull"), late,
		sampleToken("t4", bob, "pull", "pull")}
	err := write(s, func(ctx context.Context, a *Agreed) error {
		for _, tk := range tokens {
			if err := a.CreateToken(ctx, tk); err != nil {
				return err
			}
		}
		if err := a.RevokeToken(ctx, "t1", created); err != nil {
			return err
		}
		return a.RevokeTokensOf(ctx, alice, early)
	})
	if err != nil {
		t.Fatal(err)
	}
	// t3 was created after the revocation time: it counts as revoked at its creation.
	for id, want := range map[string]time.Time{"t1": created, "t2": early, "t3": later, "t4": {}} {
		tk, err := s.Token(ctx, id)
		if err != nil || !tk.RevokedAt.Equal(want) {
			t.Errorf("token %s: revoked at %v, %v; want %v", id, tk.RevokedAt, err, want)
		}
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		return a.RevokeTokensOf(ctx, alice, created.AddDate(9000, 0, 0))
	})
	if err == nil {
		t.Error("RevokeTokensOf in the year 11026")
	}
}

// TestAgreedCanceled checks that every write of users and tokens reports an error, and writes nothing, when the
// context of its transaction ends in the middle.
func TestAgreedCanceled(t *testing.T) {
	s := newStore(t)
	id := createUser(t, s, localUser("alice", "developer"))
	err := write(s, func(ctx context.Context, a *Agreed) error {
		return a.CreateToken(ctx, sampleToken("t1", id, "pull", "pull"))
	})
	if err != nil {
		t.Fatal(err)
	}
	later := created.Add(time.Hour)
	for name, call := range map[string]func(context.Context, *Agreed) error{
		"CreateUser": func(ctx context.Context, a *Agreed) error {
			_, err := a.CreateUser(ctx, localUser("bob", "reader"))
			return err
		},
		"SetUserRole":     func(ctx context.Context, a *Agreed) error { return a.SetUserRole(ctx, id, "admin") },
		"SetUserDisabled": func(ctx context.Context, a *Agreed) error { return a.SetUserDisabled(ctx, id, true) },
		"SetPasswordHash": func(ctx context.Context, a *Agreed) error { return a.SetPasswordHash(ctx, id, "$h", true) },
		"EndSessions": func(ctx context.Context, a *Agreed) error {
			_, err := a.EndSessions(ctx, id)
			return err
		},
		"EnabledAdmins": func(ctx context.Context, a *Agreed) error {
			_, err := a.EnabledAdmins(ctx)
			return err
		},
		"CreateToken": func(ctx context.Context, a *Agreed) error {
			return a.CreateToken(ctx, sampleToken("t2", id, "pull", "pull"))
		},
		"RevokeToken":    func(ctx context.Context, a *Agreed) error { return a.RevokeToken(ctx, "t1", later) },
		"RevokeTokensOf": func(ctx context.Context, a *Agreed) error { return a.RevokeTokensOf(ctx, id, later) },
		"MarkRotated":    func(ctx context.Context, a *Agreed) error { return a.MarkRotated(ctx, "t1", "t1", later) },
		"Token": func(ctx context.Context, a *Agreed) error {
			_, err := a.Token(ctx, "t1")
			return err
		},
		"User": func(ctx context.Context, a *Agreed) error {
			_, err := a.User(ctx, id)
			return err
		},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		err := s.WriteAgreed(ctx, func(a *Agreed) error {
			cancel()
			return call(ctx, a)
		})
		if err == nil {
			t.Errorf("%s after the end of the context: no error", name)
		}
	}
	if u, err := s.User(context.Background(), id); err != nil || u.Role != "developer" || u.Disabled {
		t.Errorf("the user after the canceled writes: %+v, %v", u, err)
	}
}
