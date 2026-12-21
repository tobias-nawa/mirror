// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"testing"
	"time"
)

// TestWithExemptions: an exemption of the database lifts the cooldown of its exact version until its end and no
// longer, covers no other version, and never lifts a deny entry.
func TestWithExemptions(t *testing.T) {
	l, in := baseCase()
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	g := Grant{Package: "next", Version: "16.5.2", Owner: "carol", Reason: "release", Expires: in.Now.Add(time.Hour)}
	exempt, err := p.WithExemptions([]Grant{g})
	if err != nil {
		t.Fatal(err)
	}
	denied, err := exempt.WithEntries([]Entry{{Package: "next", Version: "16.5.2", Reason: "incident"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		p       *Policy
		version string
		at      time.Time
		want    Code
	}{
		{"without", p, "16.5.2", in.Now, CodeCooldownActive},
		{"with", exempt, "16.5.2", in.Now, CodeExemption},
		{"another version", exempt, "16.5.3", in.Now, CodeCooldownActive},
		{"at its end", exempt, "16.5.2", g.Expires, CodeCooldownActive},
		{"deny entry", denied, "16.5.2", in.Now, CodeDenyList},
	} {
		x := in
		x.Policy, x.Version.Version, x.Now = c.p, c.version, c.at
		if d := Decide(x); d.Code != c.want {
			t.Errorf("%s: %+v, want %s", c.name, d, c.want)
		}
	}
	if len(p.exemptions) != 0 {
		t.Error("WithExemptions changed the policy it copied")
	}
}

func TestNormalizeGrant(t *testing.T) {
	l, _ := baseCase()
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	ok := Grant{Package: "next", Version: "16.5.2", Owner: "o", Reason: "r", Expires: time.Unix(9, 0)}
	for _, c := range []struct {
		name, field string
		change      func(*Grant)
	}{
		{"no name", "package", func(g *Grant) { g.Package = "" }},
		{"prefix", "package", func(g *Grant) { g.Package = "next*" }},
		{"no version", "version", func(g *Grant) { g.Version = "" }},
		{"no owner", "reason", func(g *Grant) { g.Owner = " " }},
		{"no expiry", "expires", func(g *Grant) { g.Expires = time.Time{} }},
		{"unreadable name", "package", func(g *Grant) { g.Package = "ne xt" }},
		{"range", "version", func(g *Grant) { g.Version = "^16.5.2" }},
		{"tag", "version", func(g *Grant) { g.Version = "latest" }},
	} {
		g := ok
		c.change(&g)
		_, err := NormalizeGrant(p.normalize, p.exactKey, g)
		var ee *EntryError
		if !errors.As(err, &ee) || ee.Field != c.field {
			t.Errorf("%s: %v, want a finding on %s", c.name, err, c.field)
		}
	}
	if _, err := NormalizeGrant(nil, nil, ok); !errors.Is(err, errNoRules) {
		t.Errorf("without rules: %v", err)
	}
	_, err = p.WithExemptions([]Grant{ok, {Package: "x"}})
	var at *EntryAtError
	if !errors.As(err, &at) || at.Index != 1 {
		t.Errorf("a bad exemption: %v", err)
	}
	if _, err := (*Policy)(nil).WithExemptions(nil); err == nil {
		t.Error("a nil policy took exemptions")
	}
}

// TestWithReleases: a release of the database lets a version that the feed lists through until its end, only while
// policy.allow_malware_release is on, and leaves the exemptions as they were.
func TestWithReleases(t *testing.T) {
	l, in := baseCase()
	l.Global.AllowMalwareRelease = true
	in.Feed.Status, in.Version = FeedListed, published("next", "16.5.2", "2026-12-01T00:00:00Z")
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	in.Feed.Reports = []string{"MAL-1"}
	g := Grant{Package: "next", Version: "16.5.2", Owner: "security", Reason: "false positive",
		Expires: in.Now.Add(time.Hour), Reports: []string{"MAL-1"}}
	released, err := p.WithReleases([]Grant{g})
	if err != nil {
		t.Fatal(err)
	}
	l.Global.AllowMalwareRelease = false
	off, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	if off, err = off.WithReleases([]Grant{g}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		p    *Policy
		at   time.Time
		want Code
	}{
		{"without", p, in.Now, CodeMalware},
		{"with", released, in.Now, CodeMalwareRelease},
		{"at its end", released, g.Expires, CodeMalware},
		{"not allowed", off, in.Now, CodeMalware},
	} {
		x := in
		x.Policy, x.Now = c.p, c.at
		if d := Decide(x); d.Code != c.want {
			t.Errorf("%s: %+v, want %s", c.name, d, c.want)
		}
	}
	if len(p.releases) != 0 || len(released.exemptions) != 0 {
		t.Error("WithReleases changed the policy it copied or added an exemption")
	}
	if _, err := p.WithReleases([]Grant{{Package: "x"}}); err == nil {
		t.Error("a bad release was added")
	}
}

// TestReleaseAnswersItsReports: a release of the database lifts the malware block only while every report of the
// feed is one that it answered; a new report, or a listing without ids, ends its effect. A release of the config
// file has no reports and answers any. A release of the database without reports is refused.
func TestReleaseAnswersItsReports(t *testing.T) {
	l, in := baseCase()
	l.Global.AllowMalwareRelease = true
	in.Feed.Status, in.Version = FeedListed, published("next", "16.5.2", "2026-12-01T00:00:00Z")
	g := Grant{Package: "next", Version: "16.5.2", Owner: "security", Reason: "false positive",
		Expires: in.Now.Add(time.Hour)}
	file := l
	file.Mirror.MalwareReleases = []Grant{g}
	fromFile, err := Merge(file)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	g.Reports = []string{"MAL-1", "MAL-2"}
	db, err := p.WithReleases([]Grant{g})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		p       *Policy
		reports []string
		want    Code
	}{
		{"the reports it answered", db, []string{"MAL-2", "MAL-1"}, CodeMalwareRelease},
		{"one of them", db, []string{"MAL-1"}, CodeMalwareRelease},
		{"a new report", db, []string{"MAL-1", "MAL-3"}, CodeMalware},
		{"no ids", db, nil, CodeMalware},
		{"no release", p, []string{"MAL-1"}, CodeMalware},
		{"the config file, a new report", fromFile, []string{"MAL-3"}, CodeMalwareRelease},
		{"the config file, no ids", fromFile, nil, CodeMalwareRelease},
	} {
		x := in
		x.Policy, x.Feed.Reports = c.p, c.reports
		// A release that a new report ended raises an alert; a version without a release blocks without one.
		voided := c.want == CodeMalware && c.p == db
		if d := Decide(x); d.Code != c.want || d.Alert != voided {
			t.Errorf("%s: %+v, want %s, alert %v", c.name, d, c.want, voided)
		}
	}
	g.Reports = []string{}
	if _, err := p.WithReleases([]Grant{g}); err == nil {
		t.Error("a release of the database without reports was added")
	}
	if _, err := p.WithExemptions([]Grant{g}); err != nil {
		t.Errorf("an exemption needs no reports: %v", err)
	}
}
