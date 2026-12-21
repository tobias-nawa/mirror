// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// exemptionOps answers with one open request of carol, one own request of bob, one rejected request, one
// exemption of the web UI that ends within a day, and one of the config file.
func exemptionOps() *fakeOps {
	now := time.Now()
	open := admin.RequestView{ID: "7", Mirror: "npm-main", Package: "<next>", Version: "16.5.2", Reason: "release",
		Requester: "carol", State: "open", BlockCode: "cooldown-active", CreatedAt: stamp(now), ETag: `"r7"`}
	own := open
	own.ID, own.Requester, own.ETag = "8", "bob", `"r8"`
	closed := open
	closed.ID, closed.State, closed.DecidedBy = "9", "rejected", "alice"
	old := closed
	old.ID, old.CreatedAt = "10", stamp(now.Add(-40*day))
	web := admin.ExemptionView{ID: "3", Mirror: "npm-main", Package: "vite", Version: "8.4.5", Owner: "erin",
		Expires: stamp(now.Add(12 * time.Hour)), Source: "database", ETag: `"e3"`}
	file := admin.ExemptionView{ID: "f1", Mirror: "npm-main", Package: "urllib3", Version: "2.8.1",
		Owner: "alice", Expires: stamp(now.Add(30 * day)), Source: "file"}
	byID := map[string]admin.RequestView{"7": open, "8": own, "9": closed}
	return &fakeOps{
		listRequests: func() (admin.RequestPage, error) {
			return admin.RequestPage{Items: []admin.RequestView{open, own, closed, old}}, nil
		},
		getRequest: func(id string) (admin.RequestView, error) {
			if v, ok := byID[id]; ok {
				return v, nil
			}
			return admin.RequestView{}, admin.NewProblem("not-found", "no request has this id")
		},
		listExemptions: func() (admin.ExemptionPage, error) {
			return admin.ExemptionPage{Items: []admin.ExemptionView{web, file}}, nil
		},
		getExemption: func(id string) (admin.ExemptionView, error) {
			if id == "3" {
				return web, nil
			}
			return admin.ExemptionView{}, admin.NewProblem("not-found", "no exemption has this id")
		},
	}
}

func TestExemptionList(t *testing.T) {
	h := pagesHandler(t, "security-admin", &fakeAccount{approveOwn: true}, exemptionOps())
	w := do(h, http.MethodGet, "/exemptions?closed=1", nil)
	expect(t, "the list", w, http.StatusOK, "Open requests <bdi>2</bdi>", "<bdi>&lt;next&gt;</bdi>",
		`href="/exemptions/requests/7">Decide...`, `href="/exemptions/requests/8">own request`, "Add exemption...",
		"In force <bdi>2</bdi>", "web UI", "config file", "left", `href="/exemptions/in-force/3/shorten"`,
		"Closed, last 30 days <bdi>1</bdi>", ">rejected<", "by <bdi>alice</bdi>")
	if strings.Contains(w.Body.String(), "/exemptions/in-force/f1/") {
		t.Error("an exemption of the config file has Shorten or Revoke")
	}
	w = do(pagesHandler(t, "admin", &fakeAccount{}, exemptionOps()), http.MethodGet, "/exemptions", nil)
	if strings.Contains(w.Body.String(), "Add exemption...") || !strings.Contains(w.Body.String(), "Show") {
		t.Errorf("the list without own approval:\n%s", w.Body)
	}
	for name, change := range map[string]func(*fakeOps){
		"requests": func(o *fakeOps) {
			o.listRequests = func() (admin.RequestPage, error) {
				return admin.RequestPage{}, admin.NewProblem(admin.ProblemForbidden, "needs exemptions.approve")
			}
		},
		"exemptions": func(o *fakeOps) {
			o.listExemptions = func() (admin.ExemptionPage, error) {
				return admin.ExemptionPage{}, admin.NewProblem(admin.ProblemForbidden, "needs exemptions.approve")
			}
		},
	} {
		ops := exemptionOps()
		change(ops)
		expect(t, name, do(pagesHandler(t, "admin", &fakeAccount{}, ops), http.MethodGet, "/exemptions", nil),
			http.StatusForbidden, "cannot read:")
	}
}

func TestExemptionDecide(t *testing.T) {
	ops := exemptionOps()
	var expires time.Time
	var match []string
	ops.approve = func(id string, ifMatch []string, at time.Time, bodyErr error) error {
		if bodyErr != nil {
			return bodyErr
		}
		expires, match = at, ifMatch
		if id == "9" {
			return admin.NewProblem("wrong-state", "the request was decided by alice")
		}
		return nil
	}
	ops.reject = func(id string, _ []string, reason string) error {
		if reason == "" {
			return admin.NewProblem(admin.ProblemInvalidRequest, "reason: required")
		}
		if id == "404" {
			return admin.NewProblem("not-found", "no request has this id")
		}
		return nil
	}
	own := &fakeAccount{}
	h := pagesHandler(t, "admin", own, ops)
	expect(t, "the decision", do(h, http.MethodGet, "/exemptions/requests/7", nil), http.StatusOK, "Asked by",
		`action="/exemptions/requests/7/approve"`, `value="&#34;r7&#34;"`)
	w := do(h, http.MethodGet, "/exemptions/requests/8", nil)
	expect(t, "the own request", w, http.StatusOK, "approval by another security admin or admin")
	if strings.Contains(w.Body.String(), "/approve") {
		t.Error("the own request offers Approve while own approval is off")
	}
	expect(t, "the own request with own approval", do(pagesHandler(t, "admin", &fakeAccount{approveOwn: true}, ops),
		http.MethodGet, "/exemptions/requests/8", nil), http.StatusOK, "alert own-approval")
	expect(t, "no request", do(h, http.MethodGet, "/exemptions/requests/404", nil), http.StatusNotFound,
		"cannot read:")
	form := url.Values{"etag": {`"r7"`}, "expires": {"2026-12-31 18:55"}}
	if w := do(h, http.MethodPost, "/exemptions/requests/7/approve", form); w.Code != http.StatusSeeOther ||
		!expires.Equal(time.Date(2026, 12, 31, 18, 55, 0, 0, time.UTC)) || match[0] != `"r7"` {
		t.Errorf("approve: %d %v %v", w.Code, expires, match)
	}
	expect(t, "an expiry that is no time", do(h, http.MethodPost, "/exemptions/requests/7/approve",
		url.Values{"expires": {"<soon>"}}), http.StatusBadRequest, "not approved:", `value="&lt;soon&gt;"`)
	expect(t, "a decided request", do(h, http.MethodPost, "/exemptions/requests/9/approve", form),
		http.StatusConflict, "decided by alice")
	expect(t, "a gone request", do(h, http.MethodPost, "/exemptions/requests/404/reject",
		url.Values{"reason": {"x"}}), http.StatusNotFound, "not rejected:")
	expect(t, "a reject without a reason", do(h, http.MethodPost, "/exemptions/requests/7/reject", nil),
		http.StatusBadRequest, "not rejected:")
	if w := do(h, http.MethodPost, "/exemptions/requests/7/reject", url.Values{"reason": {"wait"}}); w.Code !=
		http.StatusSeeOther {
		t.Errorf("reject: %d", w.Code)
	}
}

func TestExemptionChanges(t *testing.T) {
	ops := exemptionOps()
	ops.grant = func(g admin.GrantRequest, bodyErr error) error {
		if bodyErr != nil {
			return bodyErr
		}
		if g.Owner == "" {
			return admin.NewProblem(admin.ProblemInvalidRequest, "owner: required")
		}
		return nil
	}
	ops.shorten = func(id string, _ []string, at time.Time, bodyErr error) error {
		switch {
		case bodyErr != nil:
			return bodyErr
		case id != "3":
			return admin.NewProblem("not-found", "no exemption has this id")
		case at.Year() > 2030:
			return admin.NewProblem(admin.ProblemInvalidRequest, "expires: earlier only")
		}
		return nil
	}
	ops.revoke = func(id string, ifMatch []string) error {
		if len(ifMatch) == 0 {
			return admin.NewProblem("precondition-required", "this change needs If-Match")
		}
		return nil
	}
	h := pagesHandler(t, "admin", &fakeAccount{approveOwn: true}, ops)
	expect(t, "the form", do(h, http.MethodGet, "/exemptions/new", nil), http.StatusOK, `value="npm-main"`,
		"own-approval")
	form := url.Values{"mirror": {"npm-main"}, "package": {"next"}, "version": {"16.5.2"}, "owner": {"carol"},
		"reason": {"release"}, "expires": {"2026-12-31 00:00"}}
	if w := do(h, http.MethodPost, "/exemptions", form); w.Code != http.StatusSeeOther {
		t.Errorf("grant: %d\n%s", w.Code, w.Body)
	}
	form.Del("owner")
	expect(t, "a grant without an owner", do(h, http.MethodPost, "/exemptions", form), http.StatusBadRequest,
		"not added: <bdi>owner: required</bdi>", `value="release"`)
	expect(t, "the shorten form", do(h, http.MethodGet, "/exemptions/in-force/3/shorten", nil), http.StatusOK,
		"New expiry", `value="&#34;e3&#34;"`)
	expect(t, "no exemption", do(h, http.MethodGet, "/exemptions/in-force/9/shorten", nil), http.StatusNotFound,
		"cannot read:")
	if w := do(h, http.MethodPost, "/exemptions/in-force/3/shorten", url.Values{"expires": {"2027-01-01 00:00"}}); w.Code != http.StatusSeeOther {
		t.Errorf("shorten: %d", w.Code)
	}
	expect(t, "a later expiry", do(h, http.MethodPost, "/exemptions/in-force/3/shorten",
		url.Values{"expires": {"2031-01-01 00:00"}}), http.StatusBadRequest, "not changed:", "2031-01-01 00:00")
	expect(t, "the shorten of no exemption", do(h, http.MethodPost, "/exemptions/in-force/9/shorten",
		url.Values{"expires": {"2027-01-01 00:00"}}), http.StatusNotFound, "not changed:")
	expect(t, "the revocation", do(h, http.MethodGet, "/exemptions/in-force/3/revoke", nil), http.StatusOK,
		"decided without the exemption")
	expect(t, "a revocation without an ETag", do(h, http.MethodPost, "/exemptions/in-force/3/revoke", nil),
		http.StatusPreconditionRequired, "not revoked:")
	if w := do(h, http.MethodPost, "/exemptions/in-force/3/revoke", url.Values{"etag": {`"e3"`}}); w.Code !=
		http.StatusSeeOther {
		t.Errorf("revoke: %d", w.Code)
	}
}

func TestExemptionsWithoutCaller(t *testing.T) {
	h := pagesHandler(t, "admin", &fakeAccount{noCaller: true}, exemptionOps())
	for _, target := range []string{"/exemptions", "/exemptions/requests/7", "/exemptions/in-force/3/revoke"} {
		if w := do(h, http.MethodGet, target, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("GET %s: %d", target, w.Code)
		}
	}
	for _, target := range []string{"/exemptions", "/exemptions/requests/7/approve", "/exemptions/requests/7/reject",
		"/exemptions/in-force/3/shorten", "/exemptions/in-force/3/revoke"} {
		if w := do(h, http.MethodPost, target, url.Values{"expires": {"2027-01-01 00:00"}}); w.Code !=
			http.StatusUnauthorized {
			t.Errorf("POST %s: %d", target, w.Code)
		}
	}
}

func TestExemptionFormTooLarge(t *testing.T) {
	h := pagesHandler(t, "admin", &fakeAccount{}, exemptionOps())
	big := url.Values{"reason": {strings.Repeat("x", 70<<10)}}
	for _, target := range []string{"/exemptions", "/exemptions/requests/7/approve", "/exemptions/requests/7/reject",
		"/exemptions/in-force/3/shorten", "/exemptions/in-force/3/revoke"} {
		if w := do(h, http.MethodPost, target, big); w.Code != http.StatusBadRequest {
			t.Errorf("a large form to %s: %d", target, w.Code)
		}
	}
	if err := expiry("")(&time.Time{}); !errors.As(err, new(*admin.Problem)) {
		t.Errorf("an empty expiry: %v", err)
	}
}
