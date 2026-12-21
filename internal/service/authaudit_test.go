// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
)

const testPassword = "correct horse battery staple"

// operator is an operator on the host as the local socket names it: the account and the process of the caller.
func operator(name string, notes ...auth.Note) auth.Actor {
	if notes == nil {
		notes = []auth.Note{{Name: "uid", Value: "0"}, {Name: "pid", Value: "77"}}
	}
	return auth.LocalActor(name).From(auth.Origin{Notes: notes})
}

// accounts returns the accounts of st, which write their entries to the audit log of node-1 through AuthAudit.
func accounts(t *testing.T, st *store.Store) (*auth.Manager, *audit.Log) {
	t.Helper()
	log, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	m, err := auth.NewManager(st, auth.DefaultSettings(), AuthAudit(log))
	if err != nil {
		t.Fatal(err)
	}
	return m, log
}

// allEntries returns every entry of log, the oldest first.
func allEntries(t *testing.T, log *audit.Log) []audit.Entry {
	t.Helper()
	p, err := log.Query(context.Background(), audit.Filter{}, audit.Cursor{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(p.Entries)
	return p.Entries
}

func entryNotes(t *testing.T, e audit.Entry) []audit.Note {
	t.Helper()
	var d struct {
		Notes []audit.Note `json:"notes"`
	}
	if err := json.Unmarshal(e.Details, &d); err != nil {
		t.Fatal(err)
	}
	return d.Notes
}

// TestAuthAuditEntries writes changes of accounts and tokens through the real audit log: each entry names the actor,
// the port, the client address, and the facts of the change, with the notes of the origin first, and holds no secret.
func TestAuthAuditEntries(t *testing.T) {
	t.Parallel()
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	ctx := context.Background()
	root := operator("root")
	id, err := m.CreateUser(ctx, root, auth.NewUser{Name: "alice", Role: auth.Admin, Password: testPassword})
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("192.0.2.15")
	alice := auth.PersonActor(auth.Person{ID: id, Name: "alice", Role: auth.Admin}).From(auth.Origin{
		Port: auth.AdminPort, Address: addr})
	tk, err := m.CreateToken(ctx, root, auth.TokenRequest{Kind: auth.APIToken, Name: "siem", Machine: true,
		Scopes: []auth.Scope{auth.StatusRead}})
	if err != nil {
		t.Fatal(err)
	}
	next, err := m.RotateToken(ctx, alice, tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeToken(ctx, alice, next.ID); err != nil {
		t.Fatal(err)
	}
	want := []wantEntry{
		{audit.UserCreate, "local:root", audit.LocalSocket, "", audit.Note{Name: "name", Value: "alice"}},
		{audit.TokenCreate, "local:root", audit.LocalSocket, "", audit.Note{Name: "owner", Value: "machine"}},
		{audit.TokenRotate, "user:1", audit.AdminPort, addr.String(), audit.Note{Name: "rotated_from", Value: tk.ID}},
		{audit.TokenRevoke, "user:1", audit.AdminPort, addr.String(), audit.Note{Name: "id", Value: next.ID}},
		{audit.TokenRevoke, "user:1", audit.AdminPort, addr.String(), audit.Note{Name: "revoked_with",
			Value: next.ID}},
	}
	got := allEntries(t, log)
	if len(got) != len(want) {
		t.Fatalf("%d entries, want %d", len(got), len(want))
	}
	secrets := []string{testPassword, tk.Secret.Reveal(), next.Secret.Reveal(), "mirror_", "$argon2"}
	for i, w := range want {
		w.check(t, i, got[i], secrets)
	}
}

// wantEntry is what an entry of a change of an account or a token holds; note is one of its notes.
type wantEntry struct {
	kind  audit.Kind
	actor string
	port  audit.Port
	addr  string
	note  audit.Note
}

func (w wantEntry) check(t *testing.T, i int, e audit.Entry, secrets []string) {
	t.Helper()
	notes := entryNotes(t, e)
	if e.Kind != w.kind || e.Actor != w.actor || e.Port != w.port || e.Address != w.addr ||
		!slices.Contains(notes, w.note) {
		t.Errorf("entry %d: %s %s %s %q %v, want %s %s %s %q with %v", i, e.Kind, e.Actor, e.Port, e.Address,
			notes, w.kind, w.actor, w.port, w.addr, w.note)
	}
	if w.port == audit.LocalSocket && (len(notes) < 2 || !reflect.DeepEqual(notes[:2], []audit.Note{
		{Name: "uid", Value: "0"}, {Name: "pid", Value: "77"}})) {
		t.Errorf("entry %d: notes %v, want uid and pid first", i, notes)
	}
	for _, secret := range secrets {
		if strings.Contains(string(e.Details), secret) {
			t.Errorf("entry %d holds a secret: %s", i, e.Details)
		}
	}
}

// TestAuthAuditRefusedRollsBack gives the audit log entries it refuses: the change is undone with the entry.
func TestAuthAuditRefusedRollsBack(t *testing.T) {
	t.Parallel()
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	ctx := context.Background()
	root := operator("root")
	id, err := m.CreateUser(ctx, root, auth.NewUser{Name: "alice", Role: auth.Admin, Password: testPassword})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := m.CreateUser(ctx, root, auth.NewUser{Name: "dev", Role: auth.Developer, Password: testPassword})
	if err != nil {
		t.Fatal(err)
	}
	alice := auth.PersonActor(auth.Person{ID: id, Name: "alice", Role: auth.Admin})
	addr := netip.MustParseAddr("192.0.2.1")
	uid, sid, pid := auth.Note{Name: "uid", Value: "0"}, auth.Note{Name: "sid", Value: "S-1-5-18"},
		auth.Note{Name: "pid", Value: "77"}
	before := len(allEntries(t, log))
	for _, c := range []struct {
		name string
		by   auth.Actor
		want string
	}{
		{"operator name with a control character", operator("ro\x01ot"), "control character"},
		{"local socket without origin", auth.LocalActor("root"), "names the pid"},
		{"local socket without pid", operator("root", uid), "names the pid"},
		{"local socket without uid or sid", operator("root", pid), "names the pid"},
		{"local socket with uid and sid", operator("root", uid, sid, pid), "names the pid"},
		{"local socket with two pids", operator("root", uid, pid, pid), "names the pid"},
		{"local socket with an address", auth.LocalActor("root").From(auth.Origin{Address: addr,
			Notes: []auth.Note{uid, pid}}), "no client address"},
		{"local socket with a port", auth.LocalActor("root").From(auth.Origin{Port: auth.AdminPort,
			Notes: []auth.Note{uid, pid}}), "no client address and no port"},
		{"person without an address", alice.From(auth.Origin{Port: auth.AdminPort}), "no client address"},
		{"person without a port", alice.From(auth.Origin{Address: addr}), "names no port"},
		{"person on the metrics port", alice.From(auth.Origin{Port: auth.MetricsPort, Address: addr}),
			"metrics port"},
	} {
		_, err := m.CreateToken(ctx, c.by, auth.TokenRequest{Kind: auth.PullToken, Name: "ci", Machine: true})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: CreateToken: %v, want an error with %q", c.name, err, c.want)
		}
		if err := m.SetRole(ctx, c.by, dev, auth.Reader); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: SetRole: %v, want an error with %q", c.name, err, c.want)
		}
	}
	tokens, err := st.Tokens(ctx)
	if err != nil || len(tokens) != 0 {
		t.Errorf("%d tokens after refused entries, %v", len(tokens), err)
	}
	u, err := st.User(ctx, dev)
	if err != nil || u.Role != string(auth.Developer) {
		t.Errorf("role %q after refused entries, %v", u.Role, err)
	}
	if n := len(allEntries(t, log)); n != before {
		t.Errorf("%d entries after refused entries, want %d", n, before)
	}
}

func TestAuthKindsAreAuditKinds(t *testing.T) {
	t.Parallel()
	for _, k := range auth.RecordKinds() {
		if !audit.Kind(k).Known() {
			t.Errorf("auth writes the kind %s, which the audit log does not know", k)
		}
	}
}

// failSecond is the Auditor of the core that refuses the second entry of a change, after the first went to the
// audit log.
type failSecond struct {
	next  auth.Auditor
	calls int
}

var errSecond = errors.New("the second entry cannot be written")

func (f *failSecond) Record(ctx context.Context, w *store.AuditWriter, r auth.Record) error {
	f.calls++
	if f.calls == 2 {
		return errSecond
	}
	return f.next.Record(ctx, w, r)
}

// TestAuthAuditLaterEntryFails disables a user with a token: the entry user.disable goes to the audit log first, the
// token.revoke after it fails, and the whole change goes, with the entry already appended.
func TestAuthAuditLaterEntryFails(t *testing.T) {
	t.Parallel()
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	ctx := context.Background()
	root := operator("root")
	dev, err := m.CreateUser(ctx, root, auth.NewUser{Name: "dev", Role: auth.Developer, Password: testPassword})
	if err != nil {
		t.Fatal(err)
	}
	devActor := auth.PersonActor(auth.Person{ID: dev, Name: "dev", Role: auth.Developer}).From(auth.Origin{
		Port: auth.UserPort, Address: netip.MustParseAddr("192.0.2.7")})
	tk, err := m.CreateToken(ctx, devActor, auth.TokenRequest{Kind: auth.PullToken, Name: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	rec := &failSecond{next: AuthAudit(log)}
	failing, err := auth.NewManager(st, auth.DefaultSettings(), rec)
	if err != nil {
		t.Fatal(err)
	}
	before := len(allEntries(t, log))
	if err := failing.SetDisabled(ctx, root, dev, true); !errors.Is(err, errSecond) || rec.calls != 2 {
		t.Fatalf("SetDisabled: %v after %d entries, want the refusal of the second", err, rec.calls)
	}
	if n := len(allEntries(t, log)); n != before {
		t.Errorf("%d entries after the failed change, want %d", n, before)
	}
	u, err := st.User(ctx, dev)
	if err != nil || u.Disabled {
		t.Errorf("user disabled %v after the failed change, %v", u.Disabled, err)
	}
	got, err := st.Token(ctx, tk.ID)
	if err != nil || !got.RevokedAt.IsZero() {
		t.Errorf("token revoked at %v after the failed change, %v", got.RevokedAt, err)
	}
}

// TestAuthAuditHoldsNoPassword writes every change of a password or a secret through the real audit log and checks
// the bytes of each entry, as the export writes them: no password, no break-glass secret, and no password hash.
func TestAuthAuditHoldsNoPassword(t *testing.T) {
	t.Parallel()
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	ctx := context.Background()
	root := operator("root")
	admin, err := m.CreateUser(ctx, root, auth.NewUser{Name: "admin", Role: auth.Admin, Password: testPassword})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := m.CreateUser(ctx, root, auth.NewUser{Name: "dev", Role: auth.Developer, Password: testPassword})
	if err != nil {
		t.Fatal(err)
	}
	from := auth.Origin{Port: auth.AdminPort, Address: netip.MustParseAddr("192.0.2.15")}
	adminActor := auth.PersonActor(auth.Person{ID: admin, Name: "admin", Role: auth.Admin}).From(from)
	const reset, own = "a reset passphrase, long enough", "my own passphrase, long enough"
	if err := m.ResetPassword(ctx, adminActor, dev, reset); err != nil {
		t.Fatal(err)
	}
	devActor := auth.PersonActor(auth.Person{ID: dev, Name: "dev", Role: auth.Developer}).From(from)
	if err := m.ChangePassword(ctx, devActor, reset, own); err != nil {
		t.Fatal(err)
	}
	first, err := m.CreateBreakGlass(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.RotateBreakGlass(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{testPassword, reset, own, first.Reveal(), second.Reveal(), "$argon2"}
	for _, id := range []int64{admin, dev} {
		u, err := st.User(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		forbidden = append(forbidden, string(u.PasswordHash))
	}
	entries := allEntries(t, log)
	if len(entries) != 6 {
		t.Fatalf("%d entries, want 6", len(entries))
	}
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range forbidden {
			if strings.Contains(string(line), s) {
				t.Errorf("entry %s holds a password, a secret, or a hash: %s", e.Kind, line)
			}
		}
	}
}
