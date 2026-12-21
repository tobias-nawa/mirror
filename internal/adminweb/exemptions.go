// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"net/http"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// The requests and exemptions of every user (docs/screens/exemptions.md, "Admin web UI"). Every change sends the
// ETag that the page read, so a decision of another person in between is refused, never overwritten.

const exemptionsPath = "/exemptions"

// expiryForm is the form of an expiry on the pages: a date and a time in UTC.
const expiryForm = "2006-01-02 15:04"

// closedDays is how far back the line "Closed, last 30 days" counts.
const closedDays = 30

// Request is a request for an exemption as the pages show it.
type Request struct {
	admin.RequestView
	Asked time.Time
	// Own is set for a request of the person who reads the page.
	Own bool
}

// Exemption is an exemption as the pages show it; Left is set below 24 hours.
type Exemption struct {
	admin.ExemptionView
	Until time.Time
	Left  time.Duration
}

// exemptionsPage is the content of the list of requests and exemptions.
type exemptionsPage struct {
	Open, Closed []Request
	InForce      []Exemption
	ShowClosed   bool
	CanAdd       bool
}

// decidePage is the content of the decision of one request.
type decidePage struct {
	Request
	OwnApproval bool
	Expires     string
	Refused     []web.Message
}

// expiryPage is the content of the form that shortens or revokes one exemption.
type expiryPage struct {
	Exemption
	Expires string
	Refused []web.Message
}

// grantPage is the content of the form of an exemption without a request.
type grantPage struct {
	Mirrors []string
	In      admin.GrantRequest
	Expires string
	Refused []web.Message
}

func (p pages) exemptions(mux *http.ServeMux) {
	p.handle(mux, "GET "+exemptionsPath, p.exemptionList)
	p.handle(mux, "GET "+exemptionsPath+"/requests/{id}", p.decide)
	p.handle(mux, "POST "+exemptionsPath+"/requests/{id}/approve", p.approve)
	p.handle(mux, "POST "+exemptionsPath+"/requests/{id}/reject", p.reject)
	p.handle(mux, "GET "+exemptionsPath+"/new", p.grantForm)
	p.handle(mux, "POST "+exemptionsPath, p.grant)
	p.handle(mux, "GET "+exemptionsPath+"/in-force/{id}/shorten", p.expiryForm("exemption-shorten"))
	p.handle(mux, "POST "+exemptionsPath+"/in-force/{id}/shorten", p.shorten)
	p.handle(mux, "GET "+exemptionsPath+"/in-force/{id}/revoke", p.expiryForm("exemption-revoke"))
	p.handle(mux, "POST "+exemptionsPath+"/in-force/{id}/revoke", p.revokeExemption)
}

func (p pages) exemptionList(w http.ResponseWriter, r *http.Request) {
	who, err := p.caller(r)
	var reqs admin.RequestPage
	var ex admin.ExemptionPage
	if err == nil {
		reqs, err = p.ops.ListRequests(r.Context(), who, mustQuery(admin.RequestParams, "sort", "created_at",
			"limit", "500"))
	}
	if err == nil {
		ex, err = p.ops.ListExemptions(r.Context(), who, mustQuery(admin.ExemptionParams, "state", "active",
			"limit", "500"))
	}
	if err != nil {
		p.refused(w, r, "common.cannot-read", "/", err)
		return
	}
	me := p.viewer(r)
	now := time.Now()
	out := exemptionsPage{ShowClosed: r.URL.Query().Get("closed") == "1", CanAdd: p.acc.ApproveOwnRequest()}
	for _, v := range reqs.Items {
		row := requestRow(v, me)
		switch {
		case v.State == "open":
			out.Open = append(out.Open, row)
		case now.Sub(row.Asked) < closedDays*24*time.Hour:
			out.Closed = append(out.Closed, row)
		}
	}
	for _, v := range ex.Items {
		out.InForce = append(out.InForce, exemptionRow(v, now))
	}
	p.site.Render(w, r, "exemptions", 0, out)
}

func (p pages) decide(w http.ResponseWriter, r *http.Request) {
	who, err := p.caller(r)
	var v admin.RequestView
	if err == nil {
		v, err = p.ops.GetRequest(r.Context(), who, r.PathValue("id"))
	}
	if err != nil {
		p.refused(w, r, "common.cannot-read", exemptionsPath, err)
		return
	}
	p.site.Render(w, r, "exemption-decide", 0, p.decision(r, v, "", nil))
}

func (p pages) decision(r *http.Request, v admin.RequestView, expires string, refused []web.Message) decidePage {
	return decidePage{Request: requestRow(v, p.viewer(r)), OwnApproval: p.acc.ApproveOwnRequest(), Expires: expires,
		Refused: refused}
}

func (p pages) approve(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	expires := strings.TrimSpace(r.PostForm.Get("expires"))
	who, err := p.caller(r)
	if err == nil {
		_, err = p.ops.ApproveRequest(r.Context(), who, r.PathValue("id"), etag(r.PostForm), expiry(expires))
	}
	p.decided(w, r, "exemptions.not-approved", expires, err)
}

func (p pages) reject(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	reason := strings.TrimSpace(r.PostForm.Get("reason"))
	who, err := p.caller(r)
	if err == nil {
		_, err = p.ops.RejectRequest(r.Context(), who, r.PathValue("id"), etag(r.PostForm),
			func(s *string) error { *s = reason; return nil })
	}
	p.decided(w, r, "exemptions.not-rejected", "", err)
}

// decided answers a decision: back to the list, or the decision again with the line that says why not.
func (p pages) decided(w http.ResponseWriter, r *http.Request, key, expires string, err error) {
	if err == nil {
		web.SeeOther(w, exemptionsPath)
		return
	}
	status, detail := user.Refusal(err)
	who, _ := p.caller(r)
	v, readErr := p.ops.GetRequest(r.Context(), who, r.PathValue("id"))
	if readErr != nil {
		p.refused(w, r, key, exemptionsPath, err)
		return
	}
	p.site.Render(w, r, "exemption-decide", status, p.decision(r, v, expires,
		[]web.Message{{Key: key, Args: []string{"reason", detail}}}))
}

func (p pages) grantForm(w http.ResponseWriter, r *http.Request) {
	p.site.Render(w, r, "exemption-add", 0, grantPage{Mirrors: p.acc.MirrorNames()})
}

func (p pages) grant(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	f := r.PostForm
	in := admin.GrantRequest{Mirror: f.Get("mirror"), Package: strings.TrimSpace(f.Get("package")),
		Version: strings.TrimSpace(f.Get("version")), Owner: strings.TrimSpace(f.Get("owner")),
		Reason: strings.TrimSpace(f.Get("reason"))}
	expires := strings.TrimSpace(f.Get("expires"))
	who, err := p.caller(r)
	if err == nil {
		_, err = p.ops.GrantExemption(r.Context(), who, func(g *admin.GrantRequest) error {
			*g = in
			return expiry(expires)(&g.Expires)
		})
	}
	if err == nil {
		web.SeeOther(w, exemptionsPath)
		return
	}
	status, detail := user.Refusal(err)
	p.site.Render(w, r, "exemption-add", status, grantPage{Mirrors: p.acc.MirrorNames(), In: in, Expires: expires,
		Refused: []web.Message{{Key: "exemptions.not-added", Args: []string{"reason", detail}}}})
}

// expiryForm returns the page of one exemption with the form of page: a new expiry, or the confirmation of the
// revocation.
func (p pages) expiryForm(page string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, err := p.exemption(r)
		if err != nil {
			p.refused(w, r, "common.cannot-read", exemptionsPath, err)
			return
		}
		p.site.Render(w, r, page, 0, expiryPage{Exemption: exemptionRow(v, time.Now())})
	}
}

func (p pages) exemption(r *http.Request) (admin.ExemptionView, error) {
	who, err := p.caller(r)
	if err != nil {
		return admin.ExemptionView{}, err
	}
	return p.ops.GetExemption(r.Context(), who, r.PathValue("id"))
}

func (p pages) shorten(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	expires := strings.TrimSpace(r.PostForm.Get("expires"))
	who, err := p.caller(r)
	if err == nil {
		_, err = p.ops.ShortenExemption(r.Context(), who, r.PathValue("id"), etag(r.PostForm), expiry(expires))
	}
	if err == nil {
		web.SeeOther(w, exemptionsPath)
		return
	}
	status, detail := user.Refusal(err)
	v, readErr := p.exemption(r)
	if readErr != nil {
		p.refused(w, r, "exemptions.not-changed", exemptionsPath, err)
		return
	}
	p.site.Render(w, r, "exemption-shorten", status, expiryPage{Exemption: exemptionRow(v, time.Now()),
		Expires: expires, Refused: []web.Message{{Key: "exemptions.not-changed", Args: []string{"reason", detail}}}})
}

func (p pages) revokeExemption(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	who, err := p.caller(r)
	if err == nil {
		err = p.ops.RevokeExemption(r.Context(), who, r.PathValue("id"), etag(r.PostForm))
	}
	if err != nil {
		p.refused(w, r, "exemptions.not-revoked", exemptionsPath, err)
		return
	}
	web.SeeOther(w, exemptionsPath)
}

// viewer returns the name of the person of the session of r.
func (p pages) viewer(r *http.Request) string {
	v, _ := p.view(r.Context())
	return v.Name
}

// expiry decodes the expiry field of a form, a date and a time in UTC, for the body of a change. The core checks
// the value; a text that is no time is refused here with the form the field takes.
func expiry(text string) func(*time.Time) error {
	return func(t *time.Time) error {
		v, err := time.ParseInLocation(expiryForm, text, time.UTC)
		if err != nil {
			return admin.NewProblem(admin.ProblemInvalidRequest, "expires: a date and a time in UTC, such as "+
				"2026-12-31 00:00")
		}
		*t = v
		return nil
	}
}

func requestRow(v admin.RequestView, me string) Request {
	asked, _ := time.Parse(time.RFC3339Nano, v.CreatedAt)
	return Request{RequestView: v, Asked: asked, Own: v.Requester == me}
}

func exemptionRow(v admin.ExemptionView, now time.Time) Exemption {
	until, _ := time.Parse(time.RFC3339Nano, v.Expires)
	e := Exemption{ExemptionView: v, Until: until}
	if left := until.Sub(now); left > 0 && left < 24*time.Hour {
		e.Left = left
	}
	return e
}
