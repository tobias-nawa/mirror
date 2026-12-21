// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// recordStep is one write of the Manager and the entries it must write.
type recordStep struct {
	name    string
	op      func() error
	by      Actor
	kinds   []string
	notes   []Note
	changes []Change
}

// state is every user, token, and session: the state that a write changes.
type state struct {
	users    []store.User
	tokens   []store.Token
	sessions []store.Session
}

// snapshot reads the state that a write changes.
func snapshot(t *testing.T, st *store.Store) state {
	t.Helper()
	users, err := st.Users(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := st.Tokens(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := st.Sessions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return state{users: users, tokens: tokens, sessions: sessions}
}

// runStep runs s once for each entry it writes, with that entry failing, and checks that each failed run leaves
// every user, token, and session as it was; then it runs s with no failure and checks the entries.
func runStep(t *testing.T, f *fixture, s recordStep) {
	t.Helper()
	for k := 1; ; k++ {
		before := snapshot(t, f.st)
		f.rec.start(k)
		err := s.op()
		if f.rec.calls < k {
			if err != nil {
				t.Fatalf("%s: %v", s.name, err)
			}
			checkRecords(t, s, f.rec.records)
			return
		}
		if !errors.Is(err, errRecord) {
			t.Fatalf("%s with entry %d failing: %v, want the audit log error", s.name, k, err)
		}
		if !reflect.DeepEqual(snapshot(t, f.st), before) {
			t.Fatalf("%s with entry %d failing changed the users, tokens, or sessions", s.name, k)
		}
	}
}

func checkRecords(t *testing.T, s recordStep, recs []Record) {
	t.Helper()
	kinds := make([]string, 0, len(recs))
	for _, r := range recs {
		kinds = append(kinds, r.Kind)
		if r.Actor.Name() != s.by.Name() || !reflect.DeepEqual(r.Actor.Origin(), s.by.Origin()) {
			t.Errorf("%s: actor %s %+v, want %s %+v", s.name, r.Actor.Name(), r.Actor.Origin(), s.by.Name(),
				s.by.Origin())
		}
		if r.Time.IsZero() {
			t.Errorf("%s: an entry without a time", s.name)
		}
		holdsNoSecret(t, s.name, r)
	}
	if !slices.Equal(kinds, s.kinds) {
		t.Fatalf("%s: entries %v, want %v", s.name, kinds, s.kinds)
	}
	for _, n := range s.notes {
		if !slices.Contains(recs[0].Notes, n) {
			t.Errorf("%s: notes %v lack %v", s.name, recs[0].Notes, n)
		}
	}
	if !slices.Equal(recs[0].Changes, s.changes) {
		t.Errorf("%s: changes %v, want %v", s.name, recs[0].Changes, s.changes)
	}
}

// holdsNoSecret fails when an entry holds a password, a password hash, or a token: a token and the break-glass secret
// start with mirror_, and every hash with $argon2id$.
func holdsNoSecret(t *testing.T, name string, r Record) {
	t.Helper()
	text := fmt.Sprint(r.Kind, r.Changes, r.Notes)
	for _, bad := range []string{strongPassword, otherPassword, tokenPrefix, "$argon2"} {
		if strings.Contains(text, bad) {
			t.Errorf("%s: an entry holds %q: %s", name, bad, text)
		}
	}
}

const otherPassword = "another long passphrase here"

func userNote(p Person) Note { return Note{Name: "user", Value: "user:" + strconv.FormatInt(p.ID, 10)} }

// TestEveryWriteRecords runs every write of the Manager. Each writes its entries with the actor and the origin of
// the call, and no entry holds a secret; a failed entry undoes the whole write.
func TestEveryWriteRecords(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := f.ctx
	admin := PersonActor(f.user(t, "admin", Admin)).From(Origin{Port: AdminPort,
		Address: netip.MustParseAddr("192.0.2.15")})
	root := f.root.From(Origin{Notes: []Note{{Name: "uid", Value: "0"}, {Name: "pid", Value: "4242"}}})
	devP := f.user(t, "dev", Developer)
	dev := PersonActor(devP).From(Origin{Port: UserPort})
	var first, second IssuedToken
	var carol Person
	for _, s := range []recordStep{
		{name: "CreateUser", by: root, kinds: []string{KindUserCreate}, op: func() error {
			id, err := f.m.CreateUser(ctx, root, NewUser{Name: "carol", Role: Developer, Password: strongPassword})
			carol = Person{ID: id, Name: "carol", Role: Developer}
			return err
		}, notes: []Note{{"name", "carol"}, {"kind", "local"}, {"role", "developer"}, {"must_change_password", "true"}}},
		{name: "ResetPassword", by: admin, kinds: []string{KindUserSignInChange}, op: func() error {
			return f.m.ResetPassword(ctx, admin, devP.ID, strongPassword)
		}, notes: []Note{userNote(devP), {"password", "reset"}, {"sessions_ended", "0"}}},
		{name: "ChangePassword", by: dev, kinds: []string{KindUserSignInChange}, op: func() error {
			return f.m.ChangePassword(ctx, dev, strongPassword, otherPassword)
		}, notes: []Note{userNote(devP), {"password", "changed"}, {"must_change_password", "false"}}},
		{name: "CreateToken personal", by: dev, kinds: []string{KindTokenCreate}, op: func() error {
			var err error
			first, err = f.m.CreateToken(ctx, dev, TokenRequest{Kind: PullToken, Name: "laptop", Mirrors: []string{"npm"}})
			return err
		}, notes: []Note{{"name", "laptop"}, {"kind", "pull"}, {"owner", userNote(devP).Value}, {"scopes", "pull"},
			{"mirrors", "npm"}, {"expires", "2027-03-01T09:00:00Z"}}},
		{name: "CreateToken machine", by: root, kinds: []string{KindTokenCreate}, op: func() error {
			_, err := f.m.CreateToken(ctx, root, TokenRequest{Kind: APIToken, Name: "siem", Machine: true,
				Scopes: []Scope{StatusRead, AuditRead}})
			return err
		}, notes: []Note{{"owner", "machine"}, {"scopes", "audit.read status.read"}}},
		{name: "RotateToken", by: dev, kinds: []string{KindTokenRotate}, op: func() error {
			var err error
			second, err = f.m.RotateToken(ctx, dev, first.ID)
			return err
		}, notes: []Note{{"name", "laptop"}, {"old_works_until", "2026-12-02T09:00:00Z"}}},
		{name: "RevokeToken", by: dev, kinds: []string{KindTokenRevoke, KindTokenRevoke}, op: func() error {
			return f.m.RevokeToken(ctx, dev, second.ID)
		}, notes: []Note{{"name", "laptop"}, {"kind", "pull"}}},
		{name: "CreateToken for the disable", by: dev, kinds: []string{KindTokenCreate}, op: func() error {
			_, err := f.m.CreateToken(ctx, dev, TokenRequest{Kind: PullToken, Name: "desk"})
			return err
		}},
		{name: "SetRole", by: admin, kinds: []string{KindUserChange}, op: func() error {
			return f.m.SetRole(ctx, admin, devP.ID, Reader)
		}, notes: []Note{userNote(devP)}, changes: []Change{{"role", "developer", "reader"}}},
		{name: "SetDisabled", by: admin, kinds: []string{KindUserDisable, KindTokenRevoke}, op: func() error {
			return f.m.SetDisabled(ctx, admin, devP.ID, true)
		}, notes: []Note{userNote(devP)}, changes: []Change{{"disabled", "false", "true"}}},
		{name: "SetDisabled enable", by: admin, kinds: []string{KindUserEnable}, op: func() error {
			return f.m.SetDisabled(ctx, admin, devP.ID, false)
		}, changes: []Change{{"disabled", "true", "false"}}},
		{name: "CreateBreakGlass", by: root, kinds: []string{KindUserCreate}, op: func() error {
			_, err := f.m.CreateBreakGlass(ctx, root)
			return err
		}, notes: []Note{{"name", breakGlassName}, {"kind", store.UserBreakGlass}}},
		{name: "RotateBreakGlass", by: root, kinds: []string{KindUserSignInChange}, op: func() error {
			_, err := f.m.RotateBreakGlass(ctx, root)
			return err
		}, notes: []Note{{"secret", "rotated"}}},
	} {
		runStep(t, f, s)
	}
	checkRevokes(t, f, first, second)

	// A login with a hash of older values stores a new hash, as the user who logs in.
	f.m.params.Time++
	from := Origin{Port: UserPort, Address: netip.MustParseAddr("198.51.100.7")}
	runStep(t, f, recordStep{name: "Login with a rehash", by: PersonActor(carol).From(from),
		kinds: []string{KindUserSignInChange, KindLogin}, op: func() error {
			_, _, err := f.m.Login(ctx, from, "carol", strongPassword)
			return err
		}, notes: []Note{userNote(carol), {"password", "rehashed"}}})
	sessionSteps(t, f, admin, carol, from)
}

// sessionSteps runs the writes of sessions: a login, a failed login, a logout, the ends by the user, by an admin,
// and by time, and the 100th failed login, which disables the password.
func sessionSteps(t *testing.T, f *fixture, admin Actor, carol Person, from Origin) {
	t.Helper()
	ctx := f.ctx
	by := PersonActor(carol).From(from)
	var sid SessionID
	login := func() error {
		var err error
		_, sid, err = f.m.Login(ctx, from, "carol", strongPassword)
		return err
	}
	// failed returns nil for the refusal of a login, which is the outcome the step wants.
	failed := func(err error) error {
		if errors.Is(err, ErrUnauthenticated) && !errors.Is(err, ErrUnavailable) {
			return nil
		}
		return err
	}
	runStep(t, f, recordStep{name: "Login", by: by, kinds: []string{KindLogin}, op: login,
		notes: []Note{userNote(carol), {"session_port", "user"}, {"method", "local"}}})
	runStep(t, f, recordStep{name: "Logout", by: by, kinds: []string{KindLogout}, op: func() error {
		return f.m.Logout(ctx, from, sid.Reveal())
	}, notes: []Note{userNote(carol)}})
	runStep(t, f, recordStep{name: "Login fails", by: clientActor(from), kinds: []string{KindLoginFail},
		op: func() error {
			_, _, err := f.m.Login(ctx, from, "carol", otherPassword)
			return failed(err)
		}, notes: []Note{userNote(carol), {"result", "wrong"}}})
	mustLogin := func() {
		t.Helper()
		f.rec.start(0)
		if err := login(); err != nil {
			t.Fatal(err)
		}
	}
	mustLogin()
	runStep(t, f, recordStep{name: "EndSessions own", by: by, kinds: []string{KindSessionEnd}, op: func() error {
		_, err := f.m.EndSessions(ctx, by, carol.ID)
		return err
	}, notes: []Note{userNote(carol), {"reason", "own"}}})
	mustLogin()
	list, err := f.m.Sessions(ctx, admin, carol.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("sessions of carol: %+v, %v", list, err)
	}
	runStep(t, f, recordStep{name: "EndSession by an admin", by: admin, kinds: []string{KindSessionEnd},
		op:    func() error { return f.m.EndSession(ctx, admin, list[0].Ref) },
		notes: []Note{userNote(carol), {"reason", "admin"}}})
	mustLogin()
	f.clock.advance(time.Hour)
	runStep(t, f, recordStep{name: "Session ends by time", by: SystemActor(from), kinds: []string{KindSessionEnd},
		op: func() error {
			_, err := f.m.CheckSession(ctx, from, sid.Reveal())
			return failed(err)
		}, notes: []Note{userNote(carol), {"reason", "idle"}}})
	f.rec.start(0)
	for range disableAtFails - 1 {
		f.clock.advance(time.Hour)
		_, _, _ = f.m.Login(ctx, from, "carol", otherPassword)
	}
	runStep(t, f, recordStep{name: "100th failed login", by: clientActor(from),
		kinds: []string{KindLoginFail, KindUserSignInChange}, op: func() error {
			f.clock.advance(time.Hour)
			_, _, err := f.m.Login(ctx, from, "carol", otherPassword)
			return failed(err)
		}, notes: []Note{userNote(carol), {"result", "wrong"}}})
}

// checkRevokes checks the entries of the last revocations: the token in the overlap of its rotation names the token
// whose revocation revoked it, and the token of the disabled owner names the owner.
func checkRevokes(t *testing.T, f *fixture, first, second IssuedToken) {
	t.Helper()
	f.rec.start(0)
	tk := f.token(t, f.root, TokenRequest{Kind: PullToken, Name: "chain", Machine: true})
	next, err := f.m.RotateToken(f.ctx, f.root, tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.rec.start(0)
	if err := f.m.RevokeToken(f.ctx, f.root, next.ID); err != nil {
		t.Fatal(err)
	}
	recs := f.rec.records
	if len(recs) != 2 || !slices.Contains(recs[1].Notes, Note{"id", tk.ID}) ||
		!slices.Contains(recs[1].Notes, Note{"revoked_with", next.ID}) {
		t.Errorf("entries of the revocation of a rotated token: %+v", recs)
	}
	if first.ID == "" || second.ID == "" {
		t.Error("the steps made no token")
	}
}

// TestDisableRevokesWithEntries checks that disabling a user writes one token.revoke for each token it revokes,
// naming the owner, and none for a token revoked before.
func TestDisableRevokesWithEntries(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// dev comes first: a user that an admin creates later must change the password before making a token.
	dev := f.user(t, "dev", Developer)
	admin := PersonActor(f.user(t, "admin", Admin)).From(Origin{Port: AdminPort})
	a := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken, Name: "a"})
	b := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken, Name: "b"})
	gone := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken, Name: "gone"})
	if err := f.m.RevokeToken(f.ctx, PersonActor(dev), gone.ID); err != nil {
		t.Fatal(err)
	}
	f.rec.start(0)
	if err := f.m.SetDisabled(f.ctx, admin, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range f.rec.records[1:] {
		if r.Kind != KindTokenRevoke || !slices.Contains(r.Notes, Note{"owner_disabled", userNote(dev).Value}) {
			t.Errorf("entry %+v", r)
		}
		for _, n := range r.Notes {
			if n.Name == "id" {
				ids = append(ids, n.Value)
			}
		}
	}
	want := []string{a.ID, b.ID}
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Errorf("revoked %v, want %v", ids, want)
	}
}

// TestRefusedWriteRecordsNothing checks that a write the Manager refuses writes no entry.
func TestRefusedWriteRecordsNothing(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	f.rec.start(0)
	if _, err := f.m.CreateUser(f.ctx, dev, NewUser{Name: "x", Role: Admin, Password: strongPassword}); err == nil {
		t.Fatal("a developer created a user")
	}
	if err := f.m.RevokeToken(f.ctx, dev, "0000000000000000"); err == nil {
		t.Fatal("revoked an unknown token")
	}
	if len(f.rec.records) != 0 || f.rec.calls != 0 {
		t.Errorf("refused writes wrote %d entries", f.rec.calls)
	}
}

// TestNoTokenHoldsAlertsWrite checks decision 0051 for every kind of token: no token is created with alerts.write,
// none that holds it may use it, and a stored one is refused whole. A person and an operator on the host keep it.
func TestNoTokenHoldsAlertsWrite(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	adminP := f.user(t, "admin", Admin)
	admin := PersonActor(adminP)
	f.rec.start(0)
	for _, req := range []TokenRequest{
		{Kind: PullToken, Scopes: []Scope{AlertsWrite}},
		{Kind: PullToken, Machine: true, Scopes: []Scope{AlertsWrite}},
		{Kind: APIToken, Scopes: []Scope{AlertsWrite}, Port: AdminPort},
		{Kind: APIToken, Scopes: []Scope{StatusRead, AlertsWrite}, Port: AdminPort},
		{Kind: APIToken, Machine: true, Scopes: []Scope{AlertsWrite}},
	} {
		req.Name = "acker"
		if _, err := f.m.CreateToken(f.ctx, admin, req); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s token with %v: %v, want ErrForbidden", tokenLabel(req.Kind, req.Machine), req.Scopes, err)
		}
	}
	if f.rec.calls != 0 {
		t.Errorf("refused tokens wrote %d entries", f.rec.calls)
	}
	for _, c := range []Credential{
		{ID: "1", Kind: APIToken, Scopes: []Scope{AlertsWrite}, Owner: &adminP},
		{ID: "2", Kind: APIToken, Scopes: []Scope{AlertsWrite}},
		{ID: "3", Kind: PullToken, Scopes: []Scope{AlertsWrite}, Owner: &adminP},
		{ID: "4", Kind: PullToken, Scopes: []Scope{AlertsWrite}},
	} {
		if err := Allow(tokenActor(c), AlertsWrite, ""); !errors.Is(err, ErrForbidden) {
			t.Errorf("token %s may acknowledge an alert: %v", c.ID, err)
		}
	}
	if _, err := parseScopes("acker", []string{"status.read", "alerts.write"}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a stored token with alerts.write: %v, want ErrUnauthenticated", err)
	}
	for _, a := range []Actor{admin, f.root} {
		if err := Allow(a, AlertsWrite, ""); err != nil {
			t.Errorf("%s: %v", a.Name(), err)
		}
	}
}

func TestManagerNeedsAuditor(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if _, err := NewManager(f.st, DefaultSettings(), nil); err == nil {
		t.Error("a manager without an audit log")
	}
}

// TestOriginIsCopied checks that the notes of an origin cannot be changed through the slice that set them.
func TestOriginIsCopied(t *testing.T) {
	t.Parallel()
	notes := []Note{{"pid", "1"}}
	a := LocalActor("root").From(Origin{Notes: notes})
	notes[0].Value = "2"
	got := a.Origin()
	got.Notes[0].Value = "3"
	if a.Origin().Notes[0].Value != "1" {
		t.Errorf("origin notes %v, want pid 1", a.Origin().Notes)
	}
	if len(RecordKinds()) != 13 {
		t.Errorf("RecordKinds() = %v", RecordKinds())
	}
}

// TestNoOpWritesNothing checks that a call that changes nothing succeeds without a write and without an entry:
// disabling a disabled user, enabling an enabled one, and setting the role a user has.
func TestNoOpWritesNothing(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	carol := f.user(t, "carol", Reader)
	admin := PersonActor(f.user(t, "admin", Admin))
	if err := f.m.SetDisabled(f.ctx, admin, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		op   func() error
	}{
		{"disable a disabled user", func() error { return f.m.SetDisabled(f.ctx, admin, dev.ID, true) }},
		{"same role", func() error { return f.m.SetRole(f.ctx, admin, dev.ID, Developer) }},
		{"enable an enabled user", func() error { return f.m.SetDisabled(f.ctx, admin, carol.ID, false) }},
	} {
		before := snapshot(t, f.st)
		f.rec.start(1)
		if err := c.op(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if f.rec.calls != 0 {
			t.Errorf("%s wrote %d entries", c.name, f.rec.calls)
		}
		if !reflect.DeepEqual(snapshot(t, f.st), before) {
			t.Errorf("%s changed the users, tokens, or sessions", c.name)
		}
	}
}

// TestRotateRefusesPersonOnlyScope checks that a token which holds a scope no token may hold, as a row of an older
// build can, is not rotated: the successor would carry the scope on. The database refuses to store such a token
// now, so the check runs on the row as the store returns it.
func TestRotateRefusesPersonOnlyScope(t *testing.T) {
	t.Parallel()
	for _, scopes := range [][]string{{"alerts.write"}, {"status.read", "alerts.write"}, {"users.write"}} {
		err := heldByNoToken(store.Token{Name: "acker", Scopes: scopes})
		if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "revoke it and create a new token") {
			t.Errorf("rotate a token with %v: %v", scopes, err)
		}
	}
	if err := heldByNoToken(store.Token{Name: "siem", Scopes: []string{"status.read"}}); err != nil {
		t.Errorf("rotate a token with status.read: %v", err)
	}
	f := newFixture(t)
	tk := f.token(t, f.root, TokenRequest{Kind: APIToken, Machine: true, Scopes: []Scope{StatusRead}})
	if _, err := f.m.RotateToken(f.ctx, f.root, tk.ID); err != nil {
		t.Errorf("rotate a machine token with status.read: %v", err)
	}
}
