// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package exemptions

import (
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

func grant(pkg, version string, expires time.Time) GrantRequest {
	return GrantRequest{Mirror: "npm-main", Package: pkg, Version: version, Owner: "team-web", Reason: "hotfix",
		Expires: expires}
}

// TestGrant: a grant without a request is an own approval: refused while policy.approve_own_request is off, and
// with it on marked as one and alerted. Without an alert state its entry is the last one; TestOwnApprovalAlert
// checks the stored alert.
func TestGrant(t *testing.T) {
	t.Parallel()
	f := newPlainFixture(t)
	ends := f.now.Add(time.Hour)
	_, err := f.ops.Grant(f.ctx, f.alice, body(grant("a", "1.0.0", ends)))
	f.want("off", code(err), service.ProblemOwnRequest)
	f.allowOwn(true)
	v, err := f.ops.Grant(f.ctx, f.alice, body(grant("a", "1.0.0", ends)))
	f.want("on", problemLine(err)+" "+exLine(v), "no error 1|npm-main|a|1.0.0|team-web|hotfix|"+
		"2026-12-21T10:00:00Z|active|database||user|user:2|2026-12-21T09:00:00Z|true")
	f.want("audit", f.auditLine(), `exemption.grant|npm-main|a|1.0.0||hotfix|admin|token|{"notes":[`+
		`{"name":"exemption","value":"1"},{"name":"owner","value":"team-web"},{"name":"expires",`+
		`"value":"2026-12-21T10:00:00Z"},{"name":"approval","value":"own"}]}`)
	if !strings.Contains(f.logs.String(), "alert=own-approval") {
		t.Errorf("no alert: %s", f.logs.String())
	}
	_, err = f.ops.Grant(f.ctx, f.carol, body(grant("a", "1.0.0", ends)))
	f.want("twice", problemLine(err), "already-exists /api/v1/exemptions/1")
	// Another version is another exemption; an expired one does not count.
	_, err = f.ops.Grant(f.ctx, f.carol, body(grant("a", "1.0.1", ends)))
	f.now = ends
	_, err2 := f.ops.Grant(f.ctx, f.carol, body(grant("a", "1.0.0", ends.Add(time.Hour))))
	f.want("another version, and after the end", problemLine(err)+", "+problemLine(err2), "no error, no error")
}

func TestGrantRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.allowOwn(true)
	ends := f.now.Add(time.Hour)
	with := func(change func(*GrantRequest)) func(*GrantRequest) error {
		g := grant("a", "1.0.0", ends)
		change(&g)
		return body(g)
	}
	for _, c := range []struct {
		name string
		who  service.APICaller
		body func(*GrantRequest) error
		code string
	}{
		{"no scope", f.bob, body(grant("a", "1.0.0", ends)), service.ProblemForbidden},
		{"no owner", f.alice, with(func(g *GrantRequest) { g.Owner = "" }), service.ProblemInvalidRequest},
		{"bad owner", f.alice, with(func(g *GrantRequest) { g.Owner = "a\tb" }), service.ProblemInvalidRequest},
		{"no reason", f.alice, with(func(g *GrantRequest) { g.Reason = "" }), service.ProblemInvalidRequest},
		{"range", f.alice, with(func(g *GrantRequest) { g.Version = "1.x" }), service.ProblemInvalidRequest},
		{"no mirror", f.alice, with(func(g *GrantRequest) { g.Mirror = "" }), service.ProblemInvalidRequest},
		{"past", f.alice, with(func(g *GrantRequest) { g.Expires = f.now }), service.ProblemInvalidRequest},
		{"command line", f.cli, body(grant("a", "1.0.0", ends)), service.ProblemForbidden},
	} {
		if _, err := f.ops.Grant(f.ctx, c.who, c.body); code(err) != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := f.ops.Grant(f.ctx, f.alice, badBody[GrantRequest]); err != errBody {
		t.Errorf("body: %v", err)
	}
	f.set(func(s *config.Settings) { s.Database.IgnoreSettings = true })
	if _, err := f.ops.Grant(f.ctx, f.alice, body(grant("a", "1.0.0", ends))); code(err) !=
		service.ProblemSettingsIgnored {
		t.Errorf("ignore_settings: %v", err)
	}
}

// TestShortenAndRevoke: an exemption only gets an earlier expiry that is still ahead, and a revoked one is gone.
func TestShortenAndRevoke(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.allowOwn(true)
	ends := f.now.Add(48 * time.Hour)
	v, err := f.ops.Grant(f.ctx, f.carol, body(grant("a", "1.0.0", ends)))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		who     service.APICaller
		ifMatch []string
		expires time.Time
		code    string
	}{
		{"no scope", f.reader, []string{v.ETag}, f.now.Add(time.Hour), service.ProblemForbidden},
		{"later", f.alice, []string{v.ETag}, ends.Add(time.Hour), service.ProblemInvalidRequest},
		{"same", f.alice, []string{v.ETag}, ends, service.ProblemInvalidRequest},
		{"past", f.alice, []string{v.ETag}, f.now, service.ProblemInvalidRequest},
		{"no If-Match", f.alice, nil, f.now.Add(time.Hour), service.ProblemPreconditionRequired},
		{"stale", f.alice, []string{`"x"`}, f.now.Add(time.Hour), service.ProblemPreconditionFailed},
	} {
		if _, err := f.ops.Shorten(f.ctx, c.who, v.ID, c.ifMatch, body(c.expires)); code(err) != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := f.ops.Shorten(f.ctx, f.alice, v.ID, []string{v.ETag}, badBody[time.Time]); err != errBody {
		t.Errorf("body: %v", err)
	}
	s, err := f.ops.Shorten(f.ctx, f.alice, v.ID, []string{v.ETag}, body(f.now.Add(time.Hour)))
	f.want("shorten", problemLine(err)+" "+exLine(s), "no error 1|npm-main|a|1.0.0|team-web|hotfix|"+
		"2026-12-21T10:00:00Z|active|database||user|user:3|2026-12-21T09:00:00Z|true")
	f.want("audit", f.auditLine(), `exemption.shorten|npm-main|a|1.0.0|||admin|token|{"notes":[`+
		`{"name":"exemption","value":"1"},{"name":"expires","value":"2026-12-21T10:00:00Z"},`+
		`{"name":"was","value":"2026-12-23T09:00:00Z"}]}`)
	got, err := f.ops.GetExemption(f.ctx, f.reader, v.ID)
	f.want("read again", problemLine(err)+" "+got.ETag, "no error "+s.ETag)
	f.want("revoke with the old ETag", code(f.ops.Revoke(f.ctx, f.alice, v.ID, []string{v.ETag})),
		service.ProblemPreconditionFailed)
	f.want("revoke without the scope", code(f.ops.Revoke(f.ctx, f.reader, v.ID, []string{s.ETag})),
		service.ProblemForbidden)
	f.want("revoke", problemLine(f.ops.Revoke(f.ctx, f.alice, v.ID, []string{s.ETag})), "no error")
	f.want("audit", f.auditLine(), `exemption.revoke|npm-main|a|1.0.0|||admin|token|{"notes":[`+
		`{"name":"exemption","value":"1"}]}`)
	_, err = f.ops.GetExemption(f.ctx, f.alice, v.ID)
	f.want("after the revocation", code(f.ops.Revoke(f.ctx, f.alice, v.ID, []string{s.ETag}))+" "+code(err),
		"not-found not-found")
	// A new exemption gets a new id: AUTOINCREMENT never gives the id of the revoked one again.
	n, err := f.ops.Grant(f.ctx, f.carol, body(grant("a", "1.0.0", ends)))
	f.want("a new one", problemLine(err)+" "+n.ID, "no error 2")
	f.set(func(s *config.Settings) { s.Database.IgnoreSettings = true })
	if err := f.ops.Revoke(f.ctx, f.alice, "2", []string{`"x"`}); code(err) != service.ProblemSettingsIgnored {
		t.Errorf("ignore_settings: %v", err)
	}
}

// TestFileExemptions: the exemptions of the config file are listed with the others and are read only.
func TestFileExemptions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.allowOwn(true)
	f.set(func(s *config.Settings) {
		s.Exemptions = []config.Exemption{
			{Mirror: "pypi-main", Package: "Foo_Bar", Version: "1.0", Owner: "o", Reason: "r",
				Expires: f.now.Add(time.Hour)},
			{Mirror: "npm-main", Package: "old", Version: "1.0.0", Owner: "o", Reason: "r",
				Expires: f.now.Add(-time.Hour)},
			{Mirror: "gone", Package: "x", Version: "1", Owner: "o", Reason: "r", Expires: f.now.Add(time.Hour)},
		}
	})
	if _, err := f.ops.Grant(f.ctx, f.alice, body(grant("b", "1.0.0", f.now.Add(2*time.Hour)))); err != nil {
		t.Fatal(err)
	}
	pkg := func(v ExemptionView) string { return v.Package + ":" + v.Source + ":" + v.State }
	// Sorted by expiry, then by id; an exemption of the file has no approval time and sorts first by created_at.
	for raw, want := range map[string]string{
		"source=database":                      "b:database:active",
		"state=expired":                        "old:file:expired",
		"mirror=npm-main":                      "old:file:expired b:database:active",
		"package=foo-bar":                      "foo-bar:file:active",
		"sort=-expires&limit=1":                "b:database:active next",
		"sort=-created_at&limit=1":             "b:database:active next",
		"mirror=gone&state=active":             "x:file:active",
		"sort=x":                               service.ProblemInvalidRequest,
		"state=open":                           service.ProblemInvalidRequest,
		"source=x":                             service.ProblemInvalidRequest,
		"mirror=A":                             service.ProblemInvalidRequest,
		"cursor=bad":                           service.ProblemInvalidRequest,
		"package=" + strings.Repeat("a", 1025): service.ProblemInvalidRequest,
	} {
		p, err := f.ops.ListExemptions(f.ctx, f.reader, f.query(raw, ExemptionParams))
		f.want(raw, ids(p, err, pkg), want)
	}
	p, err := f.ops.ListExemptions(f.ctx, f.reader, f.query("package=foo-bar", ExemptionParams))
	if err != nil || len(p.Items) != 1 {
		t.Fatalf("%v %+v", err, p)
	}
	py := p.Items[0]
	got, err := f.ops.GetExemption(f.ctx, f.alice, py.ID)
	f.want("get a file exemption", problemLine(err)+" "+exLine(got), "no error "+exLine(py))
	f.want("a file exemption", exLine(py), py.ID+"|pypi-main|foo-bar|1.0|o|r|2026-12-21T10:00:00Z|active|file|||||true")
	_, err = f.ops.GetExemption(f.ctx, f.alice, "f00")
	_, err2 := f.ops.GetExemption(f.ctx, f.alice, "a/b")
	f.want("ids that do not exist", code(err)+" "+code(err2), "not-found invalid-request")
	_, err = f.ops.Shorten(f.ctx, f.alice, py.ID, []string{py.ETag}, body(f.now.Add(time.Minute)))
	f.want("shorten", code(err), service.ProblemSetInFile)
	f.want("revoke", code(f.ops.Revoke(f.ctx, f.alice, py.ID, []string{py.ETag})), service.ProblemSetInFile)
	_, err = f.ops.Grant(f.ctx, f.alice, body(GrantRequest{Mirror: "pypi-main", Package: "foo.bar",
		Version: "1.0", Owner: "o", Reason: "r", Expires: f.now.Add(time.Hour)}))
	f.want("grant what the file holds", code(err), service.ProblemSetInFile)
	_, err = f.ops.ListExemptions(f.ctx, f.bob, service.Query{})
	_, err2 = f.ops.GetExemption(f.ctx, f.bob, py.ID)
	f.want("no scope", code(err)+" "+code(err2), "forbidden forbidden")
}
