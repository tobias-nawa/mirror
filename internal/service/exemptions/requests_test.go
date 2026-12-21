// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package exemptions

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
)

func TestAsk(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	v := f.ask(f.bob, "left-pad", "1.0.0")
	f.want("request", reqLine(v), "1|npm-main|left-pad|1.0.0|bob|open|cooldown-active|2026-12-21T09:00:00Z||||"+
		"|true")
	f.want("audit", f.auditLine(), `exemption.ask|npm-main|left-pad|1.0.0|cooldown-active|needs the fix|admin|`+
		`token|{"notes":[{"name":"request","value":"1"}]}`)
	// A second open request of bob for the version names the first.
	_, err := f.ops.Ask(f.ctx, f.bob, body(AskRequest{Mirror: "npm-main", Package: "left-pad", Version: "1.0.0",
		Reason: "again"}))
	f.want("a second request", problemLine(err), "already-exists /api/v1/me/exemption-requests/1")
	// Another user may ask too; a machine token asks for the user who created it.
	f.want("other requesters", f.ask(f.alice, "left-pad", "1.0.0").Requester+" "+
		f.ask(f.ci, "left-pad", "1.0.0").Requester, "alice carol")
	// A version mirror never saw is blocked with publish-time-missing: it has no end of a cooldown.
	f.decisions["2.0.0"] = policy.Decision{Action: policy.ActionBlock, Code: policy.CodePublishTimeMissing}
	f.want("publish-time-missing", f.ask(f.bob, "left-pad", "2.0.0").BlockCode, "publish-time-missing")
}

// TestAskNormalizes: the name is kept in the normal form of its package type, so a second request in another
// spelling is the same request.
func TestAskNormalizes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	py := AskRequest{Mirror: "pypi-main", Package: "Foo_Bar", Version: "1.0", Reason: "r"}
	v, err := f.ops.Ask(f.ctx, f.bob, body(py))
	f.want("pypi", problemLine(err)+" "+v.Package, "no error foo-bar")
	py.Package = "foo.bar"
	_, err = f.ops.Ask(f.ctx, f.bob, body(py))
	f.want("pypi in another spelling", problemLine(err), "already-exists /api/v1/me/exemption-requests/1")
}

func TestAskRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.decisions["6.6.6"] = policy.Decision{Action: policy.ActionBlock, Code: policy.CodeMalware}
	f.decisions["1.1.1"] = policy.Decision{Action: policy.ActionBlock, Code: policy.CodeDenyList}
	f.decisions["0.9.0"] = policy.Decision{Action: policy.ActionServe, Code: policy.CodeOK}
	ask := func(mirror, pkg, version, reason string) AskRequest {
		return AskRequest{Mirror: mirror, Package: pkg, Version: version, Reason: reason}
	}
	for _, c := range []struct {
		name   string
		who    service.APICaller
		body   func(*AskRequest) error
		code   string
		detail string
	}{
		{"no scope", f.reader, body(ask("npm-main", "a", "1.0.0", "r")), service.ProblemForbidden, ""},
		{"body", f.bob, badBody[AskRequest], "", ""},
		{"no mirror", f.bob, body(ask("nope", "a", "1.0.0", "r")), service.ProblemInvalidRequest, "/mirror"},
		{"no reason", f.bob, body(ask("npm-main", "a", "1.0.0", "")), service.ProblemInvalidRequest, "/reason"},
		{"bad reason", f.bob, body(ask("npm-main", "a", "1.0.0", "a\nb")), service.ProblemInvalidRequest, "/reason"},
		{"long name", f.bob, body(ask("npm-main", strings.Repeat("a", 1025), "1.0.0", "r")),
			service.ProblemInvalidRequest, "/package"},
		{"range", f.bob, body(ask("npm-main", "a", "^1.0.0", "r")), service.ProblemInvalidRequest, "/version"},
		{"tag", f.bob, body(ask("npm-main", "a", "latest", "r")), service.ProblemInvalidRequest, "/version"},
		{"no version", f.bob, body(ask("npm-main", "a", "", "r")), service.ProblemInvalidRequest, "/version"},
		{"no name", f.bob, body(ask("npm-main", "", "1.0.0", "r")), service.ProblemInvalidRequest, "/package"},
		{"malware", f.bob, body(ask("npm-main", "a", "6.6.6", "r")), service.ProblemNotExemptable,
			"malware"},
		{"deny entry", f.bob, body(ask("npm-main", "a", "1.1.1", "r")), service.ProblemNotExemptable, "deny-list"},
		{"served", f.bob, body(ask("npm-main", "a", "0.9.0", "r")), service.ProblemNotExemptable, "served now"},
		{"command line token", f.cli, body(ask("npm-main", "a", "1.0.0", "r")), service.ProblemForbidden,
			"command line"},
	} {
		before := f.auditCount()
		_, err := f.ops.Ask(f.ctx, c.who, c.body)
		if c.name == "body" {
			if !errors.Is(err, errBody) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		p := service.AsProblem(err)
		if p.Code != c.code || !strings.Contains(p.Detail+fieldsOf(p), c.detail) {
			t.Errorf("%s: %+v %v", c.name, p, p.FieldErrors())
		}
		if f.auditCount() != before {
			t.Errorf("%s: a refused request wrote to the audit log", c.name)
		}
	}
	f.decideErr = errors.New("db")
	if _, err := f.ops.Ask(f.ctx, f.bob, body(ask("npm-main", "a", "1.0.0", "r"))); code(err) != "internal" {
		t.Errorf("a decision that fails: %v", err)
	}
}

func fieldsOf(p *service.Problem) string {
	var out []string
	for _, e := range p.FieldErrors() {
		out = append(out, e.Pointer)
	}
	return strings.Join(out, " ")
}

func TestMyRequests(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	first := f.ask(f.bob, "a", "1.0.0")
	f.now = f.now.Add(time.Minute)
	f.ask(f.bob, "b", "1.0.0")
	f.ask(f.alice, "c", "1.0.0")
	for raw, want := range map[string]string{
		"":                        "2 1",
		"sort=created_at&limit=1": "1 next",
		"state=approved":          "",
		"state=gone":              service.ProblemInvalidRequest,
		"sort=state":              service.ProblemInvalidRequest,
	} {
		p, err := f.ops.ListMine(f.ctx, f.bob, f.query(raw, MyRequestParams))
		f.want(raw, ids(p, err, requestID), want)
	}
	for _, who := range []service.APICaller{f.reader, f.cli} {
		_, err := f.ops.ListMine(f.ctx, who, service.Query{})
		_, err2 := f.ops.GetMine(f.ctx, who, "1")
		f.want("no scope or no user", code(err)+" "+code(err2), "forbidden forbidden")
	}
	v, err := f.ops.GetMine(f.ctx, f.bob, first.ID)
	f.want("get", problemLine(err)+" "+reqLine(v), "no error "+reqLine(first))
	// The request of another user is not found, as an id that does not exist.
	for id, want := range map[string]string{"3": "not-found", "99": "not-found", "f12": "not-found",
		"0": "not-found", "x/y": "invalid-request"} {
		_, err := f.ops.GetMine(f.ctx, f.bob, id)
		f.want(id, code(err), want)
	}
}

func TestWithdraw(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	r := f.ask(f.bob, "a", "1.0.0")
	for _, c := range []struct {
		name    string
		who     service.APICaller
		id      string
		ifMatch []string
		code    string
	}{
		{"no scope", f.reader, r.ID, []string{r.ETag}, service.ProblemForbidden},
		{"no If-Match", f.bob, r.ID, nil, service.ProblemPreconditionRequired},
		{"another user", f.alice, r.ID, []string{r.ETag}, service.ProblemNotFound},
		{"stale", f.bob, r.ID, []string{`"stale"`}, service.ProblemPreconditionFailed},
	} {
		if _, err := f.ops.Withdraw(f.ctx, c.who, c.id, c.ifMatch); code(err) != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	f.now = f.now.Add(time.Hour)
	v, err := f.ops.Withdraw(f.ctx, f.bob, r.ID, []string{r.ETag})
	if err != nil || v.State != StateWithdrawn || v.DecidedBy != "bob" || v.DecidedAt != "2026-12-21T10:00:00Z" {
		t.Fatalf("%v %+v", err, v)
	}
	if e := f.lastAudit(); e.Kind != "exemption.withdraw" || e.Package != "a" {
		t.Errorf("audit %+v", e)
	}
	_, err = f.ops.Withdraw(f.ctx, f.bob, r.ID, []string{v.ETag})
	if p := service.AsProblem(err); p.Code != service.ProblemWrongState || !strings.Contains(p.Detail, "withdrawn") {
		t.Errorf("twice: %+v", p)
	}
	// A withdrawn request does not count: bob may ask again.
	f.ask(f.bob, "a", "1.0.0")
}

func TestRequestCloses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	r := f.ask(f.bob, "a", "1.0.0")
	f.now = f.now.Add(7 * 24 * time.Hour)
	v, err := f.ops.GetRequest(f.ctx, f.alice, r.ID)
	if err != nil || v.State != StateClosed {
		t.Fatalf("at the end of the cooldown: %v %+v", err, v)
	}
	_, err = f.approve(f.alice, v, f.now.Add(time.Hour))
	if p := service.AsProblem(err); p.Code != service.ProblemWrongState || !strings.Contains(p.Detail, "closed") {
		t.Errorf("approve a closed request: %+v", p)
	}
	// A closed request does not count either.
	f.ask(f.bob, "a", "1.0.0")
}
