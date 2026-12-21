// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/exemptions"
)

// scenarioSight: a pull of a version that the upstream does not list leaves no record, so a request for an exemption
// of it gets version-not-seen, also after the pull; a pull of a listed version that is blocked records it, and a
// request is then taken. Each package type finds a version on its own path: a package document (npm, PyPI, Cargo,
// NuGet), the .info of the version (Go), or the file itself (Maven).
func scenarioSight(t *testing.T, e *e2e) {
	w := e.w
	pkg, listed, unlisted := w.pkg("demo"), w.version("1.1.0"), w.version("9.9.9")
	w.publish(e.up, pkg, []release{{w.version("1.0.0"), old, w.content(pkg, w.version("1.0.0"), "a"), false},
		{listed, young, w.content(pkg, listed, "b"), false}})
	ops, ctx, who := e.exemptionOps()
	ask := func(version string) string {
		_, err := ops.Ask(ctx, who, func(r *exemptions.AskRequest) error {
			*r = exemptions.AskRequest{Mirror: "main", Package: pkg, Version: version, Reason: "needs the fix"}
			return nil
		})
		if err == nil {
			return ""
		}
		return service.AsProblem(err).Code
	}
	if got := ask(unlisted); got != service.ProblemVersionNotSeen {
		t.Errorf("before the pull: %q", got)
	}
	if got, body := e.get(w.file(pkg, unlisted)); got == http.StatusOK {
		t.Fatalf("the unlisted version was served: %s", body)
	}
	if got := ask(unlisted); got != service.ProblemVersionNotSeen {
		t.Errorf("after a pull of a version the upstream does not list: %q", got)
	}
	e.want(w.file(pkg, listed), http.StatusForbidden, "cooldown-active")
	if got := ask(listed); got != "" {
		t.Errorf("after a blocked pull of a listed version: %q", got)
	}
}

// exemptionOps returns the exemption operations of an API on the node of e, with the core as the Decider, and a
// caller with a personal token of a developer.
func (e *e2e) exemptionOps() (*exemptions.Ops, context.Context, service.APICaller) {
	e.t.Helper()
	ctx := service.WithClientAddress(context.Background(), netip.MustParseAddr("192.0.2.1"))
	api, err := service.NewAPI(service.APIOptions{Store: e.st, Accounts: e.accounts, Audit: e.log,
		Settings: e.settings, Decider: e.core, NodeID: "node-1", Now: func() time.Time { return e2eNow }})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = api.Close(context.Background()) })
	operator := auth.LocalActor("root").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
	id, err := e.accounts.CreateUser(ctx, operator, auth.NewUser{Name: "bob", Role: auth.Developer,
		Password: "correct horse battery staple"})
	if err != nil {
		e.t.Fatal(err)
	}
	bob := auth.PersonActor(auth.Person{ID: id, Name: "bob", Role: auth.Developer}).From(auth.Origin{
		Port: auth.AdminPort, Address: netip.MustParseAddr("192.0.2.1")})
	tk, err := e.accounts.CreateToken(ctx, bob, auth.TokenRequest{Kind: auth.APIToken, Name: "bob",
		Scopes: []auth.Scope{auth.ExemptionsRequest}, Port: auth.AdminPort})
	if err != nil {
		e.t.Fatal(err)
	}
	who, err := api.Authenticate(ctx, service.Credentials{Port: service.AdminAPIPort,
		Authorization: []string{"Bearer " + tk.Secret.Reveal()}})
	if err != nil {
		e.t.Fatal(err)
	}
	return exemptions.New(api), ctx, who
}
