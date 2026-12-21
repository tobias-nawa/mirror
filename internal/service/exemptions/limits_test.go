// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package exemptions

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// TestVersionNotSeen: a version that mirror holds no record of can be neither asked for nor granted, and the
// refusal writes nothing.
func TestVersionNotSeen(t *testing.T) {
	f := newFixture(t)
	f.allowOwn(true)
	before := f.auditCount()
	_, err := f.ops.Ask(f.ctx, f.bob, body(AskRequest{Mirror: "npm-main", Package: "a", Version: unseen,
		Reason: "needs the fix"}))
	if code(err) != service.ProblemVersionNotSeen || !strings.Contains(service.AsProblem(err).Detail, "pull it once") {
		t.Errorf("ask: %v", err)
	}
	_, err = f.ops.Grant(f.ctx, f.alice, body(GrantRequest{Mirror: "npm-main", Package: "a", Version: unseen,
		Owner: "alice", Reason: "incident", Expires: f.now.Add(time.Hour)}))
	if code(err) != service.ProblemVersionNotSeen {
		t.Errorf("grant: %v", err)
	}
	if f.auditCount() != before {
		t.Error("a refusal wrote the audit log")
	}
}

// TestExpiryCaps: an expiry is at most policy.exemption_max_lifetime ahead and, for a version in its cooldown, not
// after the end of the cooldown; a version without a publish time has only the first cap.
func TestExpiryCaps(t *testing.T) {
	f := newFixture(t)
	f.allowOwn(true)
	day := 24 * time.Hour
	f.decisions["2.0.0"] = policy.Decision{Action: policy.ActionBlock, Code: policy.CodeCooldownActive,
		Until: f.now.Add(60 * day)}
	f.decisions["3.0.0"] = policy.Decision{Action: policy.ActionBlock, Code: policy.CodePublishTimeMissing}
	grant := func(version string, expires time.Duration) string {
		_, err := f.ops.Grant(f.ctx, f.alice, body(GrantRequest{Mirror: "npm-main", Package: "g" + version,
			Version: version, Owner: "alice", Reason: "incident", Expires: f.now.Add(expires)}))
		return detailOf(err)
	}
	approve := func(version string, expires time.Duration) string {
		_, err := f.approve(f.carol, f.ask(f.bob, "a"+version, version), f.now.Add(expires))
		return detailOf(err)
	}
	for _, c := range []struct {
		name string
		got  string
		want string
	}{
		{"grant in the cooldown", grant("1.0.0", 7*day), ""},
		{"grant past the cooldown", grant("1.0.0", 7*day+time.Second), "after the end of the cooldown"},
		{"grant past the lifetime", grant("2.0.0", 30*day+time.Second), "policy.exemption_max_lifetime"},
		{"grant without a publish time", grant("3.0.0", 30*day), ""},
		{"approve in the cooldown", approve("1.0.0", 7*day), ""},
		{"approve past the cooldown", approve("1.0.0", 8*day), "after the end of the cooldown"},
		{"approve past the lifetime", approve("2.0.0", 31*day), "policy.exemption_max_lifetime"},
	} {
		if c.want == "" && c.got != "" || !strings.Contains(c.got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, c.got, c.want)
		}
	}
	// A reload changes the cap from the next call.
	hour := time.Hour
	f.set(func(s *config.Settings) { s.Policy.ExemptionMaxLifetime = &hour })
	if got := grant("3.0.0", 2*time.Hour); !strings.Contains(got, "policy.exemption_max_lifetime") {
		t.Errorf("after a reload: %q", got)
	}
	// Settings without the key, as built by code and not by the loader, get the default.
	f.set(func(s *config.Settings) { s.Policy.ExemptionMaxLifetime = nil })
	if got := grant("3.0.0", 30*day+time.Second); !strings.Contains(got, "policy.exemption_max_lifetime") {
		t.Errorf("without the key: %q", got)
	}
}

// detailOf is the detail of the problem err, with the pointer of its field; "" for nil.
func detailOf(err error) string {
	if err == nil {
		return ""
	}
	return service.AsProblem(err).Detail
}

// TestOwnRequestByToken: a request made with a machine token is the own request of each user who created or rotated
// that token, not only of the user the token stands for now.
func TestOwnRequestByToken(t *testing.T) {
	f := newFixture(t)
	// A second admin, who changed the password the first one set, so that he may hold a token.
	id, err := f.m.CreateUser(f.ctx, operator(), auth.NewUser{Name: "dave", Role: auth.Admin,
		Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	daveActor := auth.PersonActor(auth.Person{ID: id, Name: "dave", Role: auth.Admin}).From(origin)
	if err := f.m.ChangePassword(f.ctx, daveActor, "correct horse battery staple", "another horse battery"); err != nil {
		t.Fatal(err)
	}
	dave := f.caller(f.m, daveActor, false, "dave", []auth.Scope{auth.ExemptionsApprove})
	first := f.machine(f.m, carolActor(f), "deploy", auth.ExemptionsRequest)
	before := f.ask(first, "x", "1.0.0")
	next, err := f.m.RotateToken(f.ctx, daveActor, first.TokenID())
	if err != nil {
		t.Fatal(err)
	}
	after := f.ask(f.authenticate(next.Secret.Reveal()), "y", "1.0.0")
	// dave rotated the token that carol asked with; carol created the token that dave asked with.
	if _, err := f.approve(dave, before, f.now.Add(time.Hour)); code(err) != service.ProblemOwnRequest {
		t.Errorf("dave approves the request of the token he rotated: %v", err)
	}
	if _, err := f.approve(f.carol, after, f.now.Add(time.Hour)); code(err) != service.ProblemOwnRequest {
		t.Errorf("carol approves the request of the token she created: %v", err)
	}
	if _, err := f.approve(f.alice, after, f.now.Add(time.Hour)); err != nil {
		t.Errorf("alice approves: %v", err)
	}
	// A token that no longer exists names no one.
	var r store.ExemptionRequest
	err = f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
		r, err = a.AddExemptionRequest(f.ctx, store.ExemptionRequest{Mirror: "npm-main", Type: "npm", Package: "z",
			Version: "1.0.0", Reason: "needs the fix", RequesterID: f.ids["bob"], RequestedBy: "token:gone",
			BlockCode: string(policy.CodeCooldownActive), BlockUntil: f.now.Add(time.Hour), CreatedAt: f.now})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := f.ops.GetRequest(f.ctx, f.carol, strconv.FormatInt(r.ID, 10))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.approve(f.carol, v, f.now.Add(time.Hour)); err != nil {
		t.Errorf("a request of a deleted token: %v", err)
	}
}

// authenticate returns the caller of a token secret on the admin API.
func (f *fixture) authenticate(secret string) service.APICaller {
	f.t.Helper()
	who, err := f.api.Authenticate(f.ctx, service.Credentials{Port: service.AdminAPIPort,
		Authorization: []string{"Bearer " + secret}})
	if err != nil {
		f.t.Fatal(err)
	}
	return who
}

// TestMineOfAMachineToken: a machine token sees and withdraws only the requests it made, not those of its creator
// or of the creator's other tokens; a personal token sees every request of its user.
func TestMineOfAMachineToken(t *testing.T) {
	f := newFixture(t)
	other := f.machine(f.m, carolActor(f), "nightly", auth.ExemptionsRequest)
	byCI := f.ask(f.ci, "a", "1.0.0")
	byCarol := f.ask(f.carol, "b", "1.0.0")
	byOther := f.ask(other, "c", "1.0.0")
	list := func(who service.APICaller) string {
		p, err := f.ops.ListMine(f.ctx, who, f.query("", MyRequestParams))
		return ids(p, err, requestID)
	}
	f.want("ci", list(f.ci), byCI.ID)
	f.want("carol", list(f.carol), strings.Join([]string{byOther.ID, byCarol.ID, byCI.ID}, " "))
	for _, r := range []RequestView{byCarol, byOther} {
		if _, err := f.ops.GetMine(f.ctx, f.ci, r.ID); code(err) != service.ProblemNotFound {
			t.Errorf("get %s: %v", r.ID, err)
		}
		if _, err := f.ops.Withdraw(f.ctx, f.ci, r.ID, []string{r.ETag}); code(err) != service.ProblemNotFound {
			t.Errorf("withdraw %s: %v", r.ID, err)
		}
	}
	if _, err := f.ops.GetMine(f.ctx, f.ci, byCI.ID); err != nil {
		t.Errorf("its own: %v", err)
	}
}

// TestNotFoundTellsNothing: an id that does not exist gets the same answer as a request of another user, so the
// answers do not tell which ids exist.
func TestNotFoundTellsNothing(t *testing.T) {
	f := newFixture(t)
	r := f.ask(f.carol, "a", "1.0.0")
	_, other := f.ops.GetMine(f.ctx, f.bob, r.ID)
	_, missing := f.ops.GetMine(f.ctx, f.bob, "999")
	_, admin := f.ops.GetRequest(f.ctx, f.alice, "999")
	if problemText(other) != problemText(missing) || problemText(admin) != problemText(missing) ||
		code(missing) != service.ProblemNotFound {
		t.Errorf("another user's: %s\nmissing: %s\nadmin: %s", problemText(other), problemText(missing),
			problemText(admin))
	}
	_, file := f.ops.GetExemption(f.ctx, f.alice, "f0000000000000000")
	_, row := f.ops.GetExemption(f.ctx, f.alice, "999")
	if problemText(file) != problemText(row) || code(row) != service.ProblemNotFound {
		t.Errorf("exemptions: %s / %s", problemText(file), problemText(row))
	}
}

func problemText(err error) string {
	if err == nil {
		return "no error"
	}
	p := service.AsProblem(err)
	return p.Code + ": " + p.Detail
}

// TestETagOfFullPrecision: two answers whose times differ below a second have two ETags.
func TestETagOfFullPrecision(t *testing.T) {
	at := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	a := exemptionView(store.Exemption{ID: 1, Expires: at, ApprovedAt: at}, at)
	b := exemptionView(store.Exemption{ID: 1, Expires: at.Add(500 * time.Millisecond), ApprovedAt: at}, at)
	if a.ETag == b.ETag || b.Expires != "2026-12-21T09:00:00.5Z" {
		t.Errorf("exemptions: %s %s / %s %s", a.Expires, a.ETag, b.Expires, b.ETag)
	}
	r := requestView(store.ExemptionRequest{ID: 1, CreatedAt: at}, nil, at)
	s := requestView(store.ExemptionRequest{ID: 1, CreatedAt: at.Add(time.Microsecond)}, nil, at)
	if r.ETag == s.ETag || r.CreatedAt != "2026-12-21T09:00:00Z" {
		t.Errorf("requests: %s %s / %s %s", r.CreatedAt, r.ETag, s.CreatedAt, s.ETag)
	}
}

// TestInForce: the exemption in force for a version comes from the config file first and then from the database,
// compared as the policy compares; an expired one, one of another mirror or type, and the database under
// database.ignore_settings count not.
func TestInForce(t *testing.T) {
	now := start
	s := config.Defaults()
	s.Mirrors = map[string]*config.Mirror{"npm-main": {Type: "npm"}}
	row := func(id int64, mirror, typ, version string, expires time.Time) store.Exemption {
		return store.Exemption{ID: id, Mirror: mirror, Type: typ, Package: "next", Version: version,
			Expires: expires}
	}
	later := now.Add(time.Hour)
	rows := []store.Exemption{row(1, "npm-main", "npm", "1.0.0", now), row(2, "other", "npm", "1.0.0", later),
		row(3, "npm-main", "pypi", "1.0.0", later), row(4, "npm-main", "npm", "^1", later),
		row(5, "npm-main", "npm", "1.0.0", later)}
	line := func(s *config.Settings, mirror, version string) string {
		id, exp, ok := InForce(s, rows, mirror, "next", version, now)
		return id + " " + exp.Format(time.RFC3339) + " " + strconv.FormatBool(ok)
	}
	if got := line(s, "npm-main", "1.0.0"); got != "5 "+later.Format(time.RFC3339)+" true" {
		t.Errorf("database: %s", got)
	}
	for name, c := range map[string]struct{ mirror, version string }{
		"another version": {"npm-main", "2.0.0"}, "unknown mirror": {"gone", "1.0.0"},
		"bad version": {"npm-main", "^1"},
	} {
		if _, _, ok := InForce(s, rows, c.mirror, "next", c.version, now); ok {
			t.Errorf("%s: in force", name)
		}
	}
	file := *s
	file.Exemptions = []config.Exemption{{Mirror: "npm-main", Package: "next", Version: "1.0.0", Owner: "o",
		Reason: "r", Expires: later.Add(time.Hour)}}
	if id, _, ok := InForce(&file, rows, "npm-main", "next", "1.0.0", now); !ok || !strings.HasPrefix(id, "f") {
		t.Errorf("file: %q %v", id, ok)
	}
	ignored := *s
	ignored.Database.IgnoreSettings = true
	if _, _, ok := InForce(&ignored, rows, "npm-main", "next", "1.0.0", now); ok {
		t.Error("the database counts under database.ignore_settings")
	}
}
