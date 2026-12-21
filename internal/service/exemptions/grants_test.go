// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package exemptions

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

// TestApprove: another user approves; the exemption covers the version of the request, belongs to the requester,
// and the request names it.
func TestApprove(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	r := f.ask(f.bob, "a", "1.0.0")
	f.now = f.now.Add(time.Hour)
	ends := f.now.Add(48 * time.Hour)
	v, err := f.approve(f.alice, r, ends)
	f.want("approve", problemLine(err)+" "+reqLine(v), "no error 1|npm-main|a|1.0.0|bob|approved|cooldown-active|"+
		"2026-12-21T09:00:00Z|alice|2026-12-21T10:00:00Z|1||true")
	e, err := f.ops.GetExemption(f.ctx, f.alice, v.ExemptionID)
	f.want("exemption", problemLine(err)+" "+exLine(e), "no error 1|npm-main|a|1.0.0|bob|needs the fix|"+
		"2026-12-23T10:00:00Z|active|database|1|token|user:2|2026-12-21T10:00:00Z|true")
	f.want("audit", f.auditLine(), `exemption.approve|npm-main|a|1.0.0||needs the fix|admin|token|{"notes":[`+
		`{"name":"request","value":"1"},{"name":"exemption","value":"1"},{"name":"expires",`+
		`"value":"2026-12-23T10:00:00Z"}]}`)
	if strings.Contains(f.logs.String(), alertOwnApproval) {
		t.Errorf("an alert for the approval of another user: %s", f.logs.String())
	}
	_, err = f.approve(f.carol, v, ends)
	if p := service.AsProblem(err); p.Code != service.ProblemWrongState || !strings.Contains(p.Detail, "alice") {
		t.Errorf("twice: %+v", p)
	}
	// Another open request for the version gets already-exists while the exemption is active.
	_, err = f.approve(f.alice, f.ask(f.carol, "a", "1.0.0"), ends)
	f.want("a second exemption", problemLine(err), "already-exists /api/v1/exemptions/1")
}

// TestOwnApproval: the requester approves only while policy.approve_own_request is on; that approval raises the
// alert own-approval and is marked as an own approval in the audit log.
func TestOwnApproval(t *testing.T) {
	t.Parallel()
	f := newPlainFixture(t)
	r := f.ask(f.alice, "a", "1.0.0")
	before := f.auditCount()
	_, err := f.approve(f.alice, r, f.now.Add(time.Hour))
	if code(err) != service.ProblemOwnRequest || f.auditCount() != before {
		t.Errorf("off: %v", err)
	}
	// A machine token that carol created asks for carol: her approval is her own as well.
	_, err = f.approve(f.carol, f.ask(f.ci, "b", "1.0.0"), f.now.Add(time.Hour))
	if code(err) != service.ProblemOwnRequest {
		t.Errorf("a machine token of the approver: %v", err)
	}
	f.allowOwn(true)
	v, err := f.approve(f.alice, r, f.now.Add(time.Hour))
	if err != nil || v.State != StateApproved {
		t.Fatalf("on: %v %+v", err, v)
	}
	if a := f.lastAudit(); a.Kind != "exemption.approve" || !strings.Contains(string(a.Details),
		`{"name":"approval","value":"own"}`) {
		t.Errorf("audit %+v %s", a, a.Details)
	}
	if !strings.Contains(f.logs.String(), "alert=own-approval") || strings.Contains(f.logs.String(), "needs the fix") {
		t.Errorf("the alert: %s", f.logs.String())
	}
}

func TestApproveRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	r := f.ask(f.bob, "a", "1.0.0")
	for _, c := range []struct {
		name    string
		who     service.APICaller
		id      string
		ifMatch []string
		expires func(*time.Time) error
		code    string
	}{
		{"no scope", f.bob, r.ID, []string{r.ETag}, body(f.now.Add(time.Hour)), service.ProblemForbidden},
		{"body", f.alice, r.ID, []string{r.ETag}, badBody[time.Time], ""},
		{"no If-Match", f.alice, r.ID, nil, body(f.now.Add(time.Hour)), service.ProblemPreconditionRequired},
		{"no expiry", f.alice, r.ID, []string{r.ETag}, body(time.Time{}), service.ProblemInvalidRequest},
		{"past", f.alice, r.ID, []string{r.ETag}, body(f.now), service.ProblemInvalidRequest},
		{"stale", f.alice, r.ID, []string{`"stale"`}, body(f.now.Add(time.Hour)),
			service.ProblemPreconditionFailed},
		{"unknown", f.alice, "99", []string{r.ETag}, body(f.now.Add(time.Hour)), service.ProblemNotFound},
		{"file id", f.alice, "f1", []string{r.ETag}, body(f.now.Add(time.Hour)), service.ProblemNotFound},
		{"bad id", f.alice, "a/b", []string{r.ETag}, body(f.now.Add(time.Hour)), service.ProblemInvalidRequest},
	} {
		before := f.auditCount()
		_, err := f.ops.Approve(f.ctx, c.who, c.id, c.ifMatch, c.expires)
		if c.name == "body" && err != errBody || c.name != "body" && code(err) != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
		if f.auditCount() != before {
			t.Errorf("%s wrote to the audit log", c.name)
		}
	}
	// The mirror left the config, or changed its package type, after the request.
	f.set(func(s *config.Settings) {
		s.Mirrors = map[string]*config.Mirror{"npm-main": {Type: "pypi"}}
	})
	if _, err := f.approve(f.alice, r, f.now.Add(time.Hour)); code(err) != service.ProblemWrongState {
		t.Errorf("another type: %v", err)
	}
	f.set(func(s *config.Settings) {
		s.Mirrors = map[string]*config.Mirror{"npm-main": {Type: "npm"}}
		s.Database.IgnoreSettings = true
	})
	if _, err := f.approve(f.alice, r, f.now.Add(time.Hour)); code(err) != service.ProblemSettingsIgnored {
		t.Errorf("ignore_settings: %v", err)
	}
	// An active exemption of the config file for the version counts.
	f.set(func(s *config.Settings) {
		s.Database.IgnoreSettings = false
		s.Exemptions = []config.Exemption{{Mirror: "npm-main", Package: "a", Version: "1.0.0", Owner: "o",
			Reason: "r", Expires: f.now.Add(time.Hour)}}
	})
	if _, err := f.approve(f.alice, r, f.now.Add(time.Hour)); code(err) != service.ProblemSetInFile {
		t.Errorf("in the file: %v", err)
	}
}

func TestReject(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	r := f.ask(f.bob, "a", "1.0.0")
	for _, c := range []struct {
		name, reason string
		who          service.APICaller
		ifMatch      []string
		code         string
	}{
		{"no scope", "no", f.bob, []string{r.ETag}, service.ProblemForbidden},
		{"no reason", "", f.alice, []string{r.ETag}, service.ProblemInvalidRequest},
		{"bad reason", "a\x00", f.alice, []string{r.ETag}, service.ProblemInvalidRequest},
		{"no If-Match", "no", f.alice, nil, service.ProblemPreconditionRequired},
		{"stale", "no", f.alice, []string{`"x"`}, service.ProblemPreconditionFailed},
	} {
		if _, err := f.ops.Reject(f.ctx, c.who, r.ID, c.ifMatch, body(c.reason)); code(err) != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := f.ops.Reject(f.ctx, f.alice, r.ID, nil, badBody[string]); err != errBody {
		t.Errorf("body: %v", err)
	}
	v, err := f.ops.Reject(f.ctx, f.alice, r.ID, []string{r.ETag}, body("use 1.0.1"))
	if err != nil || v.State != StateRejected || v.RejectionReason != "use 1.0.1" || v.DecidedBy != "alice" {
		t.Fatalf("%v %+v", err, v)
	}
	if a := f.lastAudit(); a.Kind != "exemption.reject" || a.Reason != "use 1.0.1" {
		t.Errorf("audit %+v", a)
	}
	// The requester may reject the own request: a rejection lets nothing through.
	own := f.ask(f.alice, "b", "1.0.0")
	if _, err := f.ops.Reject(f.ctx, f.alice, own.ID, []string{own.ETag}, body("not needed")); err != nil {
		t.Errorf("own: %v", err)
	}
	_, err = f.approve(f.carol, v, f.now.Add(time.Hour))
	if p := service.AsProblem(err); p.Code != service.ProblemWrongState || !strings.Contains(p.Detail, "alice") {
		t.Errorf("approve a rejected request: %+v", p)
	}
}

func TestListRequests(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	a := f.ask(f.bob, "a", "1.0.0")
	f.now = f.now.Add(time.Minute)
	b := f.ask(f.bob, "b", "1.0.0")
	f.now = f.now.Add(time.Minute)
	c := f.ask(f.alice, "c", "1.0.0")
	if _, err := f.ops.Reject(f.ctx, f.carol, b.ID, []string{b.ETag}, body("no")); err != nil {
		t.Fatal(err)
	}
	q := func(raw string) service.Query {
		qq, err := service.ParseQuery(raw, RequestParams...)
		if err != nil {
			t.Fatal(err)
		}
		return qq
	}
	for raw, want := range map[string]string{
		"":                        a.ID + c.ID + b.ID,
		"sort=-created_at":        c.ID + b.ID + a.ID,
		"sort=created_at":         a.ID + b.ID + c.ID,
		"state=open":              a.ID + c.ID,
		"requester=alice":         c.ID,
		"package=b":               b.ID,
		"mirror=npm-main&limit=1": a.ID,
		"mirror=pypi-main":        "",
	} {
		p, err := f.ops.ListRequests(f.ctx, f.alice, q(raw))
		var got string
		for _, v := range p.Items {
			got += v.ID
		}
		if err != nil || got != want {
			t.Errorf("%q: %v %s, want %s", raw, err, got, want)
		}
	}
	for _, raw := range []string{"sort=x", "state=x", "mirror=A_B", "package=" + strings.Repeat("a", 1025),
		"requester=" + strings.Repeat("a", 65), "cursor=bad"} {
		if _, err := f.ops.ListRequests(f.ctx, f.alice, q(raw)); code(err) != service.ProblemInvalidRequest {
			t.Errorf("%q: %v", raw, err)
		}
	}
	if _, err := f.ops.ListRequests(f.ctx, f.bob, q("")); code(err) != service.ProblemForbidden {
		t.Errorf("no scope: %v", err)
	}
	if _, err := f.ops.GetRequest(f.ctx, f.bob, a.ID); code(err) != service.ProblemForbidden {
		t.Errorf("get without the scope: %v", err)
	}
	if v, err := f.ops.GetRequest(f.ctx, f.alice, a.ID); err != nil || v != a {
		t.Errorf("get: %v %+v", err, v)
	}
}

// TestOwnApprovalAlert checks decision 0051 for the stored alert own-approval: an own approval and a grant without
// a request each raise it, linked to their entry, and the approver cannot acknowledge it; another admin can.
func TestOwnApprovalAlert(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.allowOwn(true)
	if _, err := f.approve(f.alice, f.ask(f.alice, "a", "1.0.0"), f.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	raise := f.lastAudit()
	if _, err := f.ops.Grant(f.ctx, f.carol, body(grant("b", "1.0.0", f.now.Add(time.Hour)))); err != nil {
		t.Fatal(err)
	}
	active, _, err := f.alerts.Active(f.ctx, 10)
	if err != nil || len(active) != 2 {
		t.Fatalf("active %+v, %v", active, err)
	}
	byPackage := map[string]alerts.View{}
	for _, v := range active {
		byPackage[v.Subject.Package] = v
	}
	// The entry alert.raise follows the entry of the approval in the same transaction.
	if a := byPackage["a"]; a.Kind != alertOwnApproval || raise.Kind != "alert.raise" || a.EntrySeq != raise.Seq-1 ||
		a.Subject.Mirror != "npm-main" {
		t.Errorf("the alert of the approval %+v, last entry %s %d", a, raise.Kind, raise.Seq)
	}
	f.checkAck(byPackage["a"].ID, "alice", auth.SecurityAdmin, "carol", auth.Admin)
	f.checkAck(byPackage["b"].ID, "carol", auth.Admin, "alice", auth.SecurityAdmin)
}

// checkAck checks that the approver cannot acknowledge the alert id and the other person can.
func (f *fixture) checkAck(id, approver string, approverRole auth.Role, other string, otherRole auth.Role) {
	f.t.Helper()
	addr := netip.MustParseAddr("192.0.2.9")
	for _, c := range []struct {
		name string
		role auth.Role
		want error
	}{{approver, approverRole, alerts.ErrOwnAction}, {other, otherRole, nil}} {
		by, err := alerts.Person(f.ids[c.name], string(c.role), addr)
		if err != nil {
			f.t.Fatal(err)
		}
		out, err := f.alerts.Acknowledge(f.ctx, by, []string{id}, "checked the exemption")
		if err != nil || len(out) != 1 || !errors.Is(out[0].Err, c.want) || (c.want == nil) != (out[0].Err == nil) {
			f.t.Errorf("%s acknowledges: %+v, %v; want %v", c.name, out, err, c.want)
		}
	}
}
