// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package exemptions

import (
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

// TestDatabaseFails closes the database under the operations: each one fails closed with internal and changes
// nothing. The callers were checked before, so the checks of the tokens do not reach the database.
func TestDatabaseFails(t *testing.T) {
	f := newFixture(t)
	f.allowOwn(true)
	r := f.ask(f.bob, "a", "1.0.0")
	e, err := f.ops.Grant(f.ctx, f.carol, body(grant("b", "1.0.0", f.now.Add(time.Hour))))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	expires := body(f.now.Add(time.Hour))
	q := service.Query{}
	for name, call := range map[string]func() error{
		"Ask": func() error {
			_, err := f.ops.Ask(f.ctx, f.bob, body(AskRequest{Mirror: "npm-main", Package: "c", Version: "1.0.0",
				Reason: "r"}))
			return err
		},
		"ListMine":       func() error { _, err := f.ops.ListMine(f.ctx, f.bob, q); return err },
		"ListRequests":   func() error { _, err := f.ops.ListRequests(f.ctx, f.alice, q); return err },
		"GetMine":        func() error { _, err := f.ops.GetMine(f.ctx, f.bob, r.ID); return err },
		"GetRequest":     func() error { _, err := f.ops.GetRequest(f.ctx, f.alice, r.ID); return err },
		"Withdraw":       func() error { _, err := f.ops.Withdraw(f.ctx, f.bob, r.ID, []string{r.ETag}); return err },
		"Approve":        func() error { _, err := f.approve(f.alice, r, f.now.Add(time.Hour)); return err },
		"Reject":         func() error { _, err := f.ops.Reject(f.ctx, f.alice, r.ID, []string{r.ETag}, body("n")); return err },
		"ListExemptions": func() error { _, err := f.ops.ListExemptions(f.ctx, f.alice, q); return err },
		"GetExemption":   func() error { _, err := f.ops.GetExemption(f.ctx, f.alice, e.ID); return err },
		"Grant": func() error {
			_, err := f.ops.Grant(f.ctx, f.carol, body(grant("c", "1.0.0", f.now.Add(time.Hour))))
			return err
		},
		"Shorten": func() error { _, err := f.ops.Shorten(f.ctx, f.alice, e.ID, []string{e.ETag}, expires); return err },
		"Revoke":  func() error { return f.ops.Revoke(f.ctx, f.alice, e.ID, []string{e.ETag}) },
	} {
		if err := call(); code(err) != service.ProblemInternal {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestUnknownType: a mirror whose package type has no rules for names takes no request; a reload refuses such a
// config, so this guards a bug only.
func TestUnknownType(t *testing.T) {
	f := newFixture(t)
	f.set(func(s *config.Settings) { s.Mirrors = map[string]*config.Mirror{"npm-main": {Type: "nope"}} })
	_, err := f.ops.Ask(f.ctx, f.bob, body(AskRequest{Mirror: "npm-main", Package: "a", Version: "1", Reason: "r"}))
	if code(err) != service.ProblemInvalidRequest {
		t.Errorf("%v", err)
	}
}

// FuzzAsk sends any name, version, and reason: a request is recorded, refused as invalid, or found to exist, and
// never reaches a check of the database that the operation should have made first.
func FuzzAsk(f *testing.F) {
	for _, s := range [][3]string{{"left-pad", "1.0.0", "r"}, {"@scope/name", "1.0.0-rc.1", "fix"},
		{"a*", "1.0.0", "r"}, {"a", "1.*", "r"}, {"", "", ""}, {"a\x00", "1", "r\n"}} {
		f.Add(s[0], s[1], s[2], true)
	}
	x := newFixture(f)
	f.Fuzz(func(t *testing.T, pkg, version, reason string, npm bool) {
		mirror := "npm-main"
		if !npm {
			mirror = "pypi-main"
		}
		v, err := x.ops.Ask(x.ctx, x.bob, body(AskRequest{Mirror: mirror, Package: pkg, Version: version,
			Reason: reason}))
		switch code(err) {
		case "":
			if v.Version != version || v.Package == "" || v.State != StateOpen {
				t.Errorf("%+v", v)
			}
		case service.ProblemInvalidRequest, service.ProblemAlreadyExists:
		default:
			t.Errorf("%q %q %q: %v", pkg, version, reason, err)
		}
	})
}
