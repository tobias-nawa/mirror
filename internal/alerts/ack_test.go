// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

// TestAcknowledgeOwnApproval checks decision 0051: the approver of an own approval cannot acknowledge its alert,
// another admin can, the entry alert.acknowledge names the person and holds the note, and the state is acknowledged.
func TestAcknowledgeOwnApproval(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	approver := audit.User(3)
	f.raise(Event{Kind: "own-approval", Subject: pkg("npm-main", "left-pad", "1.3.0"),
		Entry: f.event(audit.ExemptionApprove, audit.Token("t1")), Cause: approver})
	id := f.only().ID
	out, err := f.a.Acknowledge(ctx, admin(t, 3), []string{id}, "checked the request")
	if err != nil || len(out) != 1 || !errors.Is(out[0].Err, ErrOwnAction) {
		t.Fatalf("the approver acknowledged: %+v, %v", out, err)
	}
	if f.only().State != store.AlertActive || len(f.entries(audit.AlertAcknowledge)) != 0 {
		t.Fatal("a refused acknowledgment changed the alert")
	}
	out, err = f.a.Acknowledge(ctx, admin(t, 4), []string{id}, "checked the request with the team")
	if err != nil || out[0].Err != nil {
		t.Fatalf("another admin: %+v, %v", out, err)
	}
	f.checkAcknowledged(t, id, "user:4", "checked the request with the team")
}

// checkAcknowledged checks that the alert id is acknowledged by actor with note: in the row, in the one entry
// alert.acknowledge, and in the log.
func (f *fixture) checkAcknowledged(t *testing.T, id, actor, note string) {
	t.Helper()
	if n := len(f.active()); n != 0 {
		t.Errorf("active after the acknowledgment: %d", n)
	}
	e := f.entries(audit.AlertAcknowledge)
	if len(e) != 1 || e[0].Actor != actor || e[0].Reason != note || !strings.Contains(string(e[0].Details), id) {
		t.Errorf("entry: %+v", e)
	}
	r, err := f.st.Alert(context.Background(), id)
	if err != nil || r.State != store.AlertAcknowledged || r.AcknowledgedBy != actor || r.Note != note {
		t.Errorf("stored: %+v, %v", r, err)
	}
	if !strings.Contains(f.logs.String(), "alert acknowledged") {
		t.Errorf("log: %s", f.logs)
	}
}

// TestAcknowledgeChecksEveryEvent checks that the own-action check looks at every folded event, also past the 100
// links, and that a pull causes nothing: an admin whose token pulled the file acknowledges its hash-mismatch.
func TestAcknowledgeChecksEveryEvent(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	s := pkg("npm-main", "a", "1.0.0")
	for range store.MaxAlertEvents {
		f.raise(Event{Kind: "own-approval", Subject: s, Entry: f.event(audit.ExemptionApprove, audit.User(1)),
			Cause: audit.User(1)})
	}
	f.raise(Event{Kind: "own-approval", Subject: s, Entry: f.event(audit.ExemptionApprove, audit.User(2)),
		Cause: audit.User(2)})
	id := f.only().ID
	out, err := f.a.Acknowledge(ctx, admin(t, 2), []string{id}, "checked")
	if err != nil || !errors.Is(out[0].Err, ErrOwnAction) {
		t.Errorf("the cause of the 101st event acknowledged: %+v, %v", out, err)
	}
	f.raise(Event{Kind: "hash-mismatch", Subject: s, Entry: f.event(audit.PackageBlock, audit.Token("ci-of-2"))})
	var hash string
	for _, v := range f.active() {
		if v.Kind == "hash-mismatch" {
			hash = v.ID
		}
	}
	out, err = f.a.Acknowledge(ctx, admin(t, 2), []string{hash}, "compared the hashes")
	if err != nil || out[0].Err != nil {
		t.Errorf("a pull made the admin the cause: %+v, %v", out, err)
	}
}

// TestAcknowledgeRules checks the refusals of one call with several ids: each refused alert is named with its
// reason while the others are acknowledged, and a bad note or no id refuses the whole call.
func TestAcknowledgeRules(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	f.raise(Event{Kind: "break-glass-login", Subject: Subject{Port: "admin"}, Cause: audit.User(1)})
	f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Type: "npm"}})
	f.raise(Event{Kind: "blob-damaged", Subject: pkg("npm-main", "b", "2.0.0")})
	ids := map[string]string{}
	for _, v := range f.active() {
		ids[v.Kind] = v.ID
	}
	op, err := Operator("ops", "1000", []audit.Note{{Name: "uid", Value: "1000"}, {Name: "pid", Value: "42"}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.a.Acknowledge(ctx, op, []string{ids["break-glass-login"], ids["feed-update-failed"],
		"000000000000000000000000", ids["blob-damaged"]}, "checked the disk")
	if err != nil {
		t.Fatal(err)
	}
	want := []error{nil, ErrMeasured, ErrNotFound, nil}
	for i, o := range out {
		if !errors.Is(o.Err, want[i]) || (want[i] == nil) != (o.Err == nil) {
			t.Errorf("outcome %d: %v, want %v", i, o.Err, want[i])
		}
	}
	out, err = f.a.Acknowledge(ctx, op, []string{ids["blob-damaged"]}, "again")
	if err != nil || !errors.Is(out[0].Err, ErrEnded) {
		t.Errorf("an ended alert: %+v, %v", out, err)
	}
	e := f.entries(audit.AlertAcknowledge)
	if len(e) != 2 || e[0].Actor != "local:ops" || e[0].Port != audit.LocalSocket {
		t.Errorf("entries: %+v", e)
	}
	for _, c := range []struct {
		ids  []string
		note string
	}{
		{nil, "n"}, {[]string{"x"}, ""}, {[]string{"x"}, "   "}, {[]string{"x"}, strings.Repeat("n", MaxNote+1)},
		{[]string{"x"}, "a\nb"}, {[]string{"x"}, "see mirror_api_0123456789"},
		{make([]string, MaxAcknowledge+1), "n"},
	} {
		if _, err := f.a.Acknowledge(ctx, op, c.ids, c.note); err == nil {
			t.Errorf("ids %d, note %q were accepted", len(c.ids), c.note)
		}
	}
	if _, err := f.a.Acknowledge(ctx, Acknowledger{}, []string{"x"}, "n"); err == nil {
		t.Error("the zero acknowledger was accepted")
	}
}

// TestBreakGlassAdminCannotAcknowledge checks that the break-glass admin cannot acknowledge the alert of its own
// login, and another admin can.
func TestBreakGlassAdminCannotAcknowledge(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.raise(Event{Kind: "break-glass-login", Subject: Subject{Port: "admin"},
		Entry: f.event(audit.Login, audit.User(9)), Cause: audit.User(9)})
	id := f.only().ID
	out, err := f.a.Acknowledge(context.Background(), admin(t, 9), []string{id}, "it was me")
	if err != nil || !errors.Is(out[0].Err, ErrOwnAction) {
		t.Errorf("the break-glass admin acknowledged its login: %+v, %v", out, err)
	}
}

// TestNoTokenAcknowledges checks that only a person with an admin role or an operator is an acknowledger: no
// constructor takes a token, a reader or developer is refused, and a forged acknowledger with a token actor fails.
func TestNoTokenAcknowledges(t *testing.T) {
	t.Parallel()
	addr := netip.MustParseAddr("192.0.2.1")
	for _, c := range []struct {
		id   int64
		role string
		addr netip.Addr
	}{{1, "reader", addr}, {1, "developer", addr}, {0, "admin", addr}, {1, "admin", netip.Addr{}}} {
		if _, err := Person(c.id, c.role, c.addr); err == nil {
			t.Errorf("person %+v was accepted", c)
		}
	}
	if _, err := Person(1, "security-admin", addr); err != nil {
		t.Errorf("a security admin: %v", err)
	}
	if _, err := Operator("", "", nil); err == nil {
		t.Error("an operator without an id was accepted")
	}
	// Every exported constructor of Acknowledger: a new one that takes a token fails this test.
	typ := reflect.TypeFor[Acknowledger]()
	for i := range typ.NumField() {
		if typ.Field(i).IsExported() {
			t.Errorf("Acknowledger has the exported field %s, so a caller could build one from a token",
				typ.Field(i).Name)
		}
	}
	f := newFixture(t)
	f.raise(Event{Kind: "hash-mismatch", Subject: pkg("m", "p", "1")})
	forged := Acknowledger{actor: audit.Token("t1"), port: audit.AdminPort, addr: addr}
	if _, err := f.a.Acknowledge(context.Background(), forged, []string{f.only().ID}, "n"); err == nil {
		t.Error("a token acknowledged")
	}
}
