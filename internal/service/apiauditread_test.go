// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

func auditKinds(p Page[AuditView]) string {
	var out []string
	for _, e := range p.Items {
		out = append(out, e.Kind)
	}
	return strings.Join(out, ",")
}

// The audit log of newAccountsTest: alice, Bob, and carol created, the machine token, then the personal token.
const accountsAudit = "token.create,token.create,user.create,user.create,user.create"

func TestListAudit(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	alice := "user:" + strconv.FormatInt(x.admin.ID, 10)
	for raw, want := range map[string]string{
		"":                                       accountsAudit,
		"kind=user.create":                       "user.create,user.create,user.create",
		"actor=" + alice:                         "token.create",
		"actor=local:root&kind=token.create":     "token.create",
		"address=192.0.2.1":                      "token.create",
		"since=2000-01-01T00:00:00Z":             accountsAudit,
		"until=2000-01-01T00:00:00Z":             "",
		"code=ok&mirror=npm&package=a&version=1": "",
	} {
		p, err := x.api.ListAudit(ctx, x.who, query(t, raw, AuditListParams))
		if err != nil || auditKinds(p) != want {
			t.Errorf("%q: %s, %v", raw, auditKinds(p), err)
		}
	}
	p, err := x.api.ListAudit(ctx, x.who, query(t, "kind=token.create", AuditListParams))
	if err != nil || p.Items[0].ActorName != "alice" || p.Items[1].ActorName != "" || len(p.Items[0].Hash) != 64 {
		t.Errorf("actor names: %+v, %v", p.Items, err)
	}
	var seen []string
	cursor := ""
	for range 5 {
		raw := "limit=2"
		if cursor != "" {
			raw += "&cursor=" + cursor
		}
		p, err := x.api.ListAudit(ctx, x.who, query(t, raw, AuditListParams))
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, auditKinds(p))
		if cursor = p.Next; cursor == "" {
			break
		}
	}
	if strings.Join(seen, ",") != accountsAudit {
		t.Errorf("pages: %v", seen)
	}
}

func TestListAuditRefuses(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	for _, raw := range []string{"kind=made.up", "code=A", "mirror=-x", "actor=nobody", "address=x",
		"address=fe80::1%25eth0", "since=2026-01-02T00:00:00Z&until=2026-01-01T00:00:00Z", "since=x", "until=x",
		"version=" + strings.Repeat("v", 257), "limit=0", "kind=" + strings.Repeat("k", 65),
		"actor=" + strings.Repeat("a", 301), "address=" + strings.Repeat("1", 46), "version=1.*",
		"cursor=" + encodeCursor([8]byte{}, "", "1")} {
		if _, err := x.api.ListAudit(ctx, x.who, query(t, raw, AuditListParams)); codeOf(err) != ProblemInvalidRequest {
			t.Errorf("%.40q: %v", raw, err)
		}
	}
	// A cursor of this list whose id is not a number is refused like any other cursor that ListAudit did not write.
	f, binding, err := auditFilter(query(t, "", AuditListParams))
	if err != nil || f.Kind != "" {
		t.Fatal(err)
	}
	var b PageRequest
	q := query(t, "", nil)
	if b, err = q.Page(MaxPageSize, binding); err != nil {
		t.Fatal(err)
	}
	bad := encodeCursor(b.binding, "", "x")
	if _, err := x.api.ListAudit(ctx, x.who, query(t, "cursor="+bad, AuditListParams)); codeOf(err) != ProblemInvalidRequest {
		t.Errorf("a cursor with a bad id: %v", err)
	}
}

func TestAuditEntry(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	e, err := x.api.AuditEntry(ctx, x.who, "node-1", "1")
	if err != nil || e.Seq != 1 || e.Kind != "user.create" || e.Actor != "local:root" || e.Prev != strings.Repeat("0", 64) {
		t.Errorf("%+v, %v", e, err)
	}
	for _, c := range []struct{ node, seq, want string }{
		{"Node", "1", ProblemInvalidRequest}, {"node-1", "0", ProblemInvalidRequest},
		{"node-1", "01", ProblemInvalidRequest}, {"node-1", "99", ProblemNotFound},
	} {
		if _, err := x.api.AuditEntry(ctx, x.who, c.node, c.seq); codeOf(err) != c.want {
			t.Errorf("%s/%s: %v", c.node, c.seq, err)
		}
	}
}

func TestAuditReadsRefuse(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	q := query(t, "", AuditListParams)
	wrong := x.wrongScope(t)
	if _, err := x.api.ListAudit(ctx, wrong, q); !refusedFor(err, "audit.read") {
		t.Errorf("ListAudit with status.read only: %v", err)
	}
	if _, err := x.api.AuditEntry(ctx, wrong, "node-1", "1"); !refusedFor(err, "audit.read") {
		t.Errorf("AuditEntry with status.read only: %v", err)
	}
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.ListAudit(ctx, x.who, q); codeOf(err) != ProblemInternal {
		t.Errorf("ListAudit on a closed database: %v", err)
	}
	if _, err := x.api.AuditEntry(ctx, x.who, "node-1", "1"); codeOf(err) != ProblemInternal {
		t.Errorf("AuditEntry on a closed database: %v", err)
	}
}

// TestActorsReadOnlyThePage: the names of the actors of a page are read by the ids on the page, with the owners of
// its tokens, and no other user or token.
func TestActorsReadOnlyThePage(t *testing.T) {
	r := &recordNames{users: map[int64]string{1: "alice", 2: "bob"},
		tokens: map[string]store.TokenName{"t1": {Name: "ci", OwnerID: 2}, "t2": {Name: "box"}}}
	entries := []audit.Entry{{Actor: "user:1"}, {Actor: "token:t1"}, {Actor: "token:t2"}, {Actor: "user:1"},
		{Actor: "token:t1"}, {Actor: "user:x"}, {Actor: "local:root"}}
	n, err := resolveActors(context.Background(), r, entries)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(r.askedTokens) != "[[t1 t2]]" || fmt.Sprint(r.askedUsers) != "[[1 2]]" {
		t.Errorf("asked tokens %v, users %v", r.askedTokens, r.askedUsers)
	}
	if v := n.view(entries[1]); v.ActorName != "ci" || v.ActorOwner != "bob" {
		t.Errorf("token view %+v", v)
	}
	if v := n.view(entries[0]); v.ActorName != "alice" {
		t.Errorf("user view %+v", v)
	}
	for _, fail := range []*bool{&r.failUsers, &r.fail} {
		*fail = true
		if _, err := resolveActors(context.Background(), r, entries); err == nil {
			t.Error("a failed read passed")
		}
	}
}
