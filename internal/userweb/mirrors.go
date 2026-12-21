// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userweb

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// Mirrors are the operations of the mirror pages of the user port: read only (docs/screens/mirrors-list.md,
// docs/screens/mirror-detail.md, docs/screens/client-setup.md). *user.Ops implements them.
type Mirrors interface {
	ListMirrors(ctx context.Context, who user.Caller, q user.Query) (user.MirrorPage, error)
	GetMirror(ctx context.Context, who user.Caller, name string) (user.MirrorView, error)
	ClientSetup(ctx context.Context, who user.Caller, name string) (user.ClientSetup, error)
	CACertificate(ctx context.Context) ([]byte, error)
}

// mirrorsPath is the path of mirrors-list.
const mirrorsPath = "/mirrors"

type mirrorPages struct {
	site *web.Site
	acc  Account
	ops  Mirrors
	// now is the clock of the pages; nil means time.Now.
	now func() time.Time
}

// mirrorList is the content of mirrors-list on the user port: no upstream address and no cache size, since a
// reader decides nothing with them.
type mirrorList struct {
	Rows []web.MirrorRow
}

// register registers mirrors-list, mirror-detail, and client-setup.
func (p mirrorPages) register(mux *http.ServeMux) {
	mux.Handle("GET "+mirrorsPath, p.Start())
	p.site.ClientSetup(mux, p.setupCore())
	p.registerDetail(mux)
}

// Start returns mirrors-list behind the session check, for /mirrors and for the start page of the user port.
func (p mirrorPages) Start() http.Handler { return p.site.Require(http.HandlerFunc(p.list)) }

func (p mirrorPages) list(w http.ResponseWriter, r *http.Request) {
	views, err := p.all(r)
	if err != nil {
		status, detail := user.Refusal(err)
		p.site.Notice(w, r, status, web.Message{Key: "common.cannot-read", Args: []string{"reason", detail}}, "/")
		return
	}
	now := time.Now()
	out := mirrorList{Rows: make([]web.MirrorRow, 0, len(views))}
	for _, v := range views {
		out.Rows = append(out.Rows, web.NewMirrorRow(facts(v), now))
	}
	p.site.Render(w, r, "mirrors", 0, out)
}

// maxMirrorPages bounds the pages of mirrors that one page reads: 20 pages of 500 mirrors.
const maxMirrorPages = 20

// all returns every mirror the person may see, sorted by name.
func (p mirrorPages) all(r *http.Request) ([]user.MirrorView, error) {
	who, err := caller(p.acc, r)
	if err != nil {
		return nil, err
	}
	var out []user.MirrorView
	v := url.Values{"limit": {"500"}}
	for range maxMirrorPages {
		// The query holds a limit and the cursor that the core wrote, both of a form that parses.
		q, _ := user.ParseQuery(v.Encode(), user.MirrorListParams...)
		page, err := p.ops.ListMirrors(r.Context(), who, q)
		if err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		if page.Next == "" {
			break
		}
		v.Set("cursor", page.Next)
	}
	return out, nil
}

// facts are the values of a mirror that its row shows.
func facts(v user.MirrorView) web.MirrorFacts {
	return web.MirrorFacts{Name: v.Name, Type: v.Type, Cooldown: v.Policy.Cooldown, DryRun: v.Policy.DryRun,
		DryRunUntil: v.Policy.DryRunUntil, UpstreamState: v.UpstreamState.State, Since: v.UpstreamState.Since}
}

// setupCore is the core of client-setup on the user port: no Add mirror.
func (p mirrorPages) setupCore() web.ClientSetupCore {
	return web.ClientSetupCore{
		Mirrors: func(r *http.Request) ([]web.Choice, error) {
			views, err := p.all(r)
			out := make([]web.Choice, 0, len(views))
			for _, v := range views {
				out = append(out, web.Choice{Value: v.Name, Label: v.Type})
			}
			return out, err
		},
		Setup: func(r *http.Request, mirror string) (web.SetupView, error) {
			// The page reads the mirrors first, which refuses a request without a person; a caller that is
			// missing anyway is refused by the core.
			who, _ := p.acc.Caller(r.Context())
			s, err := p.ops.ClientSetup(r.Context(), who, mirror)
			return setupView(s), err
		},
		CA: func(r *http.Request) ([]byte, error) { return p.ops.CACertificate(r.Context()) },
		CreateToken: func(r *http.Request) bool {
			who, ok := p.acc.Caller(r.Context())
			return ok && p.acc.TokenForm(who, false).Pull
		},
		AddMirror: func(*http.Request) bool { return false },
		Refusal:   user.Refusal,
	}
}

// setupView is the client setup of the core as the page shows it.
func setupView(s user.ClientSetup) web.SetupView {
	out := web.SetupView{Mirror: s.Mirror, Type: s.Type, Address: s.RepositoryURL, PullWithoutToken: s.PullWithoutToken,
		CANeeded: s.CA.Needed, Fingerprint: s.CA.SHA256Fingerprint}
	for _, sn := range s.Snippets {
		out.Snippets = append(out.Snippets, web.SetupSnippet{Client: sn.Client, File: sn.File, Content: sn.Content})
	}
	return out
}
