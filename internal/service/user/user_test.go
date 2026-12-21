// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package user

import (
	"context"
	"errors"
	"testing"

	"github.com/tobias-nawa/mirror/internal/service"
)

// The operations of Ops reach the API of internal/service, whose tests cover them; the contract test in internal/
// runs them through the routes. This test covers what the package adds: the helpers that the routes use.
func TestHelpers(t *testing.T) {
	if _, err := ParseQuery("a=1", "a"); err != nil {
		t.Errorf("ParseQuery: %v", err)
	}
	if _, err := ParseQuery("b=1", "a"); AsProblem(err).Code != ProblemInvalidRequest {
		t.Errorf("an unknown parameter: %v", err)
	}
	if p := NewProblem(ProblemNotFound, "x"); p.Status() != 404 || AsProblem(p) != p {
		t.Errorf("NewProblem: %+v", p)
	}
	if AsProblem(errors.New("x")).Status() != 500 {
		t.Error("an unnamed error is not internal")
	}
	if AdminPort == "" || CallTimeout <= 0 {
		t.Error("the constants are not set")
	}
}

// TestMeChecksTheCaller: Me reaches the API, which refuses a caller that it did not check before it reads anything.
func TestMeChecksTheCaller(t *testing.T) {
	if _, err := New(&service.API{}).Me(context.Background(), Caller{}); AsProblem(err).Code != service.ProblemForbidden {
		t.Errorf("Me: %v", err)
	}
}

// TestRequestOpsCheckTheCaller: the operations on requests for an exemption reach the API, which refuses a caller
// that it did not check.
func TestRequestOpsCheckTheCaller(t *testing.T) {
	o, ctx, who := New(&service.API{}), context.Background(), Caller{}
	for name, call := range map[string]func() error{
		"ListMyRequests":    func() error { _, err := o.ListMyRequests(ctx, who, Query{}); return err },
		"AskForExemption":   func() error { _, err := o.AskForExemption(ctx, who, nil); return err },
		"GetMyRequest":      func() error { _, err := o.GetMyRequest(ctx, who, "1"); return err },
		"WithdrawMyRequest": func() error { _, err := o.WithdrawMyRequest(ctx, who, "1", nil); return err },
	} {
		if p := AsProblem(call()); p.Code != service.ProblemForbidden {
			t.Errorf("%s: %+v", name, p)
		}
	}
	if MyRequestPath("4") != "/api/v1/me/exemption-requests/4" {
		t.Error(MyRequestPath("4"))
	}
}

// TestSessionViewer: a context that passed no session check has no person.
func TestSessionViewer(t *testing.T) {
	if v, ok := SessionViewer(context.Background()); ok {
		t.Errorf("SessionViewer = %+v", v)
	}
}

// TestPackageOpsCheckTheCaller: the reads of packages and versions reach the API, which refuses a caller that it
// did not check.
func TestPackageOpsCheckTheCaller(t *testing.T) {
	o, ctx, who := New(&service.API{}), context.Background(), Caller{}
	for name, call := range map[string]func() error{
		"ListPackages":  func() error { _, err := o.ListPackages(ctx, who, "m", Query{}); return err },
		"GetPackage":    func() error { _, err := o.GetPackage(ctx, who, "m", Query{}); return err },
		"ListVersions":  func() error { _, err := o.ListVersions(ctx, who, "m", Query{}); return err },
		"GetVersion":    func() error { _, err := o.GetVersion(ctx, who, "m", Query{}); return err },
		"CheckVersions": func() error { _, err := o.CheckVersions(ctx, who, "m", nil); return err },
	} {
		if p := AsProblem(call()); p.Code != service.ProblemForbidden {
			t.Errorf("%s: %+v", name, p)
		}
	}
}
