// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package admin

import (
	"context"
	"errors"
	"testing"

	"github.com/tobias-nawa/mirror/internal/service"
)

// The operations of Ops reach the API of internal/service, whose tests cover them; the contract test in internal/
// runs them through the routes. TestHelpers and TestPaths cover what the package adds: the helpers that the routes
// use.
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
}

// TestPaths checks the paths and the constants that the routes use.
func TestPaths(t *testing.T) {
	if PinPath("2") != "/api/v1/pins/2" || NamespacePath("2") != "/api/v1/private-namespaces/2" {
		t.Error("the paths of a pin and of a private namespace")
	}
	if ExemptionPath("9") != "/api/v1/exemptions/9" {
		t.Error(ExemptionPath("9"))
	}
	if EntryPath(DenyList, "3") == "" || AuditVerificationPath("j1") == "" {
		t.Error("the paths of an entry and of a chain check are empty")
	}
	if ReleasePath("4") != "/api/v1/malware-releases/4" || ExportTimeout <= CallTimeout {
		t.Error("the path of a release or the time limit of the export")
	}
	if AdminPort == "" || CallTimeout <= 0 {
		t.Error("the constants are not set")
	}
}

// TestOpsCheckTheCaller: every operation of Ops reaches the API, which refuses a caller that it did not check before
// it reads anything.
func TestOpsCheckTheCaller(t *testing.T) {
	o, ctx, who := New(&service.API{}), context.Background(), Caller{}
	body := func(*EntryRequest) error { return nil }
	for name, call := range map[string]func() error{
		"Status":            func() error { _, err := o.Status(ctx, who); return err },
		"ListUsers":         func() error { _, err := o.ListUsers(ctx, who, Query{}); return err },
		"GetUser":           func() error { _, err := o.GetUser(ctx, who, "u"); return err },
		"ListTokens":        func() error { _, err := o.ListTokens(ctx, who, Query{}); return err },
		"GetToken":          func() error { _, err := o.GetToken(ctx, who, "t"); return err },
		"ListAudit":         func() error { _, err := o.ListAudit(ctx, who, Query{}); return err },
		"AuditEntry":        func() error { _, err := o.AuditEntry(ctx, who, "n", "1"); return err },
		"VerifyAudit":       func() error { _, err := o.VerifyAudit(ctx, who, nil); return err },
		"AuditVerification": func() error { _, err := o.AuditVerification(ctx, who, "j"); return err },
		"ListEntries":       func() error { _, err := o.ListEntries(ctx, who, DenyList, Query{}); return err },
		"GetEntry":          func() error { _, err := o.GetEntry(ctx, who, AllowList, "1"); return err },
		"CreateEntry":       func() error { _, err := o.CreateEntry(ctx, who, DenyList, body); return err },
		"DeleteEntry":       func() error { return o.DeleteEntry(ctx, who, DenyList, "1", nil) },
		"ListAlerts":        func() error { _, err := o.ListAlerts(ctx, who, Query{}); return err },
		"GetAlert":          func() error { _, err := o.GetAlert(ctx, who, "a"); return err },
		"ListRequests":      func() error { _, err := o.ListRequests(ctx, who, Query{}); return err },
		"GetRequest":        func() error { _, err := o.GetRequest(ctx, who, "1"); return err },
		"ApproveRequest":    func() error { _, err := o.ApproveRequest(ctx, who, "1", nil, nil); return err },
		"RejectRequest":     func() error { _, err := o.RejectRequest(ctx, who, "1", nil, nil); return err },
		"ListExemptions":    func() error { _, err := o.ListExemptions(ctx, who, Query{}); return err },
		"GetExemption":      func() error { _, err := o.GetExemption(ctx, who, "1"); return err },
		"GrantExemption":    func() error { _, err := o.GrantExemption(ctx, who, nil); return err },
		"ShortenExemption":  func() error { _, err := o.ShortenExemption(ctx, who, "1", nil, nil); return err },
		"RevokeExemption":   func() error { return o.RevokeExemption(ctx, who, "1", nil) },
		"Storage":           func() error { _, err := o.Storage(ctx, who); return err },
		"ListBlobs":         func() error { _, err := o.ListBlobs(ctx, who, Query{}); return err },
		"ListBlobUses":      func() error { _, err := o.ListBlobUses(ctx, who, "a", Query{}); return err },
		"ListQuarantined":   func() error { _, err := o.ListQuarantined(ctx, who, Query{}); return err },
		"GetQuarantined":    func() error { _, err := o.GetQuarantined(ctx, who, "a"); return err },
		"DeleteQuarantined": func() error { return o.DeleteQuarantined(ctx, who, "a", nil) },
		"QuarantineContent": func() error { _, err := o.QuarantinedContent(ctx, who, "a"); return err },
		"ListReleases":      func() error { _, err := o.ListReleases(ctx, who, Query{}); return err },
		"GetRelease":        func() error { _, err := o.GetRelease(ctx, who, "1"); return err },
		"CreateRelease":     func() error { _, err := o.CreateRelease(ctx, who, nil); return err },
		"DeleteRelease":     func() error { return o.DeleteRelease(ctx, who, "1", nil) },
		"ExportAudit":       func() error { _, err := o.ExportAudit(ctx, who, Query{}); return err },
		"ListPins":          func() error { _, err := o.ListPins(ctx, who, Query{}); return err },
		"GetPin":            func() error { _, err := o.GetPin(ctx, who, "1"); return err },
		"CreatePin":         func() error { _, err := o.CreatePin(ctx, who, nil); return err },
		"DeletePin":         func() error { return o.DeletePin(ctx, who, "1", nil) },
		"ListSettings":      func() error { _, err := o.ListSettings(ctx, who, Query{}); return err },
		"UpdateSettings":    func() error { _, err := o.UpdateSettings(ctx, who, nil, nil); return err },
		"ListNamespaces":    func() error { _, err := o.ListNamespaces(ctx, who, Query{}); return err },
		"GetNamespace":      func() error { _, err := o.GetNamespace(ctx, who, "1"); return err },
		"CreateNamespace":   func() error { _, err := o.CreateNamespace(ctx, who, nil); return err },
		"DeleteNamespace":   func() error { return o.DeleteNamespace(ctx, who, "1", nil) },
	} {
		if p := AsProblem(call()); p.Code != service.ProblemForbidden {
			t.Errorf("%s: %+v", name, p)
		}
	}
}
