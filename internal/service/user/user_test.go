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

// TestSessionViewer: a context that passed no session check has no person.
func TestSessionViewer(t *testing.T) {
	if v, ok := SessionViewer(context.Background()); ok {
		t.Errorf("SessionViewer = %+v", v)
	}
}
