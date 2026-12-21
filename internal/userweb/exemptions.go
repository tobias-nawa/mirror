// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userweb

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// Exemptions are the operations of the own requests for an exemption (docs/screens/exemptions.md). *user.Ops
// implements them.
type Exemptions interface {
	ListMyRequests(ctx context.Context, who user.Caller, q user.Query) (user.RequestPage, error)
	AskForExemption(ctx context.Context, who user.Caller, body func(*user.AskRequest) error) (user.RequestView, error)
	WithdrawMyRequest(ctx context.Context, who user.Caller, id string, ifMatch []string) (user.RequestView, error)
}

// exemptionsPath is the path of the own requests.
const exemptionsPath = "/exemptions"

// Request is a request for an exemption as a list shows it.
type Request struct {
	user.RequestView
	Asked time.Time
}

// myRequests is the content of the page of the own requests.
type myRequests struct {
	Requests []Request
}

// askForm is the content of the form of a new request.
type askForm struct {
	Mirrors []string
	In      user.AskRequest
	Refused []web.Message
}

type exemptionPages struct {
	site *web.Site
	acc  Account
	ops  Exemptions
}

func (p exemptionPages) register(mux *http.ServeMux) {
	mux.Handle("GET "+exemptionsPath, p.site.Require(http.HandlerFunc(p.list)))
	mux.Handle("GET "+exemptionsPath+"/ask", p.site.Require(http.HandlerFunc(p.form)))
	mux.Handle("POST "+exemptionsPath, p.site.Require(http.HandlerFunc(p.ask)))
	mux.Handle("POST "+exemptionsPath+"/{id}/withdraw", p.site.Require(http.HandlerFunc(p.withdraw)))
}

func (p exemptionPages) list(w http.ResponseWriter, r *http.Request) {
	who, err := caller(p.acc, r)
	var page user.RequestPage
	if err == nil {
		page, err = p.ops.ListMyRequests(r.Context(), who, mustQuery("limit=500"))
	}
	if err != nil {
		p.refused(w, r, "common.cannot-read", err)
		return
	}
	out := myRequests{Requests: make([]Request, 0, len(page.Items))}
	for _, v := range page.Items {
		asked, _ := time.Parse(time.RFC3339Nano, v.CreatedAt)
		out.Requests = append(out.Requests, Request{RequestView: v, Asked: asked})
	}
	p.site.Render(w, r, "exemptions", 0, out)
}

// form shows the form of a new request. From blocked-page it opens with the mirror, the package, and the version
// filled in.
func (p exemptionPages) form(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	in := user.AskRequest{Mirror: q.Get("mirror"), Package: q.Get("package"), Version: q.Get("version")}
	p.site.Render(w, r, "exemption-ask", 0, askForm{Mirrors: p.acc.MirrorNames(), In: in})
}

func (p exemptionPages) ask(w http.ResponseWriter, r *http.Request) {
	if !web.ReadForm(w, r) {
		web.Plain(w, http.StatusBadRequest, "the form cannot be read")
		return
	}
	f := r.PostForm
	in := user.AskRequest{Mirror: f.Get("mirror"), Package: strings.TrimSpace(f.Get("package")),
		Version: strings.TrimSpace(f.Get("version")), Reason: strings.TrimSpace(f.Get("reason"))}
	who, err := caller(p.acc, r)
	if err == nil {
		_, err = p.ops.AskForExemption(r.Context(), who, func(req *user.AskRequest) error {
			*req = in
			return nil
		})
	}
	if err == nil {
		web.SeeOther(w, exemptionsPath)
		return
	}
	status, detail := user.Refusal(err)
	p.site.Render(w, r, "exemption-ask", status, askForm{Mirrors: p.acc.MirrorNames(), In: in,
		Refused: []web.Message{{Key: "exemptions.not-asked", Args: []string{"reason", detail}}}})
}

func (p exemptionPages) withdraw(w http.ResponseWriter, r *http.Request) {
	if !web.ReadForm(w, r) {
		web.Plain(w, http.StatusBadRequest, "the form cannot be read")
		return
	}
	who, err := caller(p.acc, r)
	if err == nil {
		_, err = p.ops.WithdrawMyRequest(r.Context(), who, r.PathValue("id"), etag(r.PostForm))
	}
	if err != nil {
		p.refused(w, r, "exemptions.not-withdrawn", err)
		return
	}
	web.SeeOther(w, exemptionsPath)
}

func (p exemptionPages) refused(w http.ResponseWriter, r *http.Request, key string, err error) {
	status, detail := user.Refusal(err)
	p.site.Notice(w, r, status, web.Message{Key: key, Args: []string{"reason", detail}}, exemptionsPath)
}

// etag returns the ETag that a form carries for If-Match, or none.
func etag(f url.Values) []string {
	if v := f.Get("etag"); v != "" {
		return []string{v}
	}
	return nil
}

// mustQuery parses a fixed query of a page.
func mustQuery(raw string) user.Query {
	q, err := user.ParseQuery(raw, "limit")
	if err != nil {
		panic("userweb: a fixed query does not parse: " + err.Error())
	}
	return q
}
