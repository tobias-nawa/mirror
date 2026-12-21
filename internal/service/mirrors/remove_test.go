// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"crypto/sha256"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

// TestDeleteTakesWhatBelongsToTheMirror: a removal takes the entries of the mirror and its limits of pull tokens in
// the same transaction, revokes a token that it limited alone, and the entries of the audit log name both.
func TestDeleteTakesWhatBelongsToTheMirror(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	tag := f.create(npm("x", nil)).ETag
	f.create(npm("y", nil))
	var deny store.PolicyEntry
	if err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
		for _, tk := range []struct {
			id      string
			mirrors []string
		}{{"only-x", []string{"x"}}, {"x-and-y", []string{"x", "y"}}} {
			if err := a.CreateToken(f.ctx, store.Token{ID: tk.id, Kind: "pull", Name: tk.id,
				SecretSHA256: sha256.Sum256([]byte(tk.id)), CreatedBy: "local:root", CreatedAt: start,
				ExpiresAt: start.Add(24 * time.Hour), Scopes: []string{"pull"}, Mirrors: tk.mirrors}); err != nil {
				return err
			}
		}
		var err error
		deny, err = a.AddPolicyEntry(f.ctx, store.DenyEntries, store.PolicyEntry{Level: store.LevelMirror,
			Scope: "x", Type: "npm", Package: "left-pad", Reason: "r", CreatedBy: "token:t", CreatedAt: start})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.ops.Delete(f.ctx, f.admin, "x", []string{tag}); err != nil {
		t.Fatal(err)
	}
	removed := f.audit(audit.MirrorRemove)
	if len(removed) != 1 || !strings.Contains(string(removed[0].Details),
		`"name":"deny_entries","value":"1: `+strconv.FormatInt(deny.ID, 10)+`"`) ||
		!strings.Contains(string(removed[0].Details), `"name":"revoked_tokens","value":"1: only-x"`) {
		t.Fatalf("mirror.remove %+v", removed)
	}
	revoked := f.audit(audit.TokenRevoke)
	if len(revoked) != 1 || !strings.Contains(string(revoked[0].Details), `"name":"mirror_removed","value":"x"`) ||
		!strings.Contains(string(revoked[0].Details), `"value":"only-x"`) {
		t.Fatalf("token.revoke %+v", revoked)
	}
	for id, left := range map[string][]string{"only-x": nil, "x-and-y": {"y"}} {
		tk, err := f.st.Token(f.ctx, id)
		if err != nil || tk.RevokedAt.IsZero() != (left != nil) || !slices.Equal(tk.Mirrors, left) {
			t.Errorf("token %s: %+v %v", id, tk, err)
		}
	}
}

func TestListNote(t *testing.T) {
	t.Parallel()
	many := make([]string, maxListedIDs+3)
	for i := range many {
		many[i] = "1"
	}
	for _, c := range []struct {
		ids  []string
		want string
	}{
		{nil, "0"},
		{[]string{"7", "9"}, "2: 7 9"},
		{many, "53: " + strings.TrimSpace(strings.Repeat("1 ", maxListedIDs)) + " ..."},
	} {
		if got := listNote("n", c.ids); got.Value != c.want {
			t.Errorf("%v: %q", c.ids, got.Value)
		}
	}
}
