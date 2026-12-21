// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNames(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	alice := createUser(t, s, localUser("alice", "admin"))
	createUser(t, s, localUser("bob", "reader"))
	err := write(s, func(ctx context.Context, a *Agreed) error {
		for _, tk := range []Token{sampleToken("m1", 0, "api", "audit.read"),
			sampleToken("p1", alice, "api", "audit.read")} {
			if err := a.CreateToken(ctx, tk); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	users, err := s.UserNames(ctx, []int64{alice, 999})
	if err != nil || !reflect.DeepEqual(users, map[int64]string{alice: "alice"}) {
		t.Errorf("UserNames: %v, %v", users, err)
	}
	tokens, err := s.TokenNames(ctx, []string{"m1", "p1", "nope"})
	want := map[string]TokenName{"m1": {Name: sampleToken("m1", 0, "api").Name},
		"p1": {Name: sampleToken("p1", alice, "api").Name, OwnerID: alice}}
	if err != nil || !reflect.DeepEqual(tokens, want) {
		t.Errorf("TokenNames: %v, %v", tokens, err)
	}
	if got, err := s.UserNames(ctx, nil); err != nil || len(got) != 0 {
		t.Errorf("no ids: %v, %v", got, err)
	}
	if _, err := s.TokenNames(ctx, make([]string, MaxNameIDs+1)); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("too many ids: %v", err)
	}
}

func TestNamesOnAClosedStore(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	mustClose(t, s)
	if _, err := s.UserNames(context.Background(), []int64{1}); err == nil {
		t.Error("UserNames passed")
	}
	if _, err := s.TokenNames(context.Background(), []string{"a"}); err == nil {
		t.Error("TokenNames passed")
	}
}
