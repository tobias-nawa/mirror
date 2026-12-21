// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"net/http"
	"net/url"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// mirrorListPath is the path of mirrors-list (docs/screens/mirrors-list.md).
const mirrorListPath = "/mirrors"

// mirrorList is the content of mirrors-list on the admin port: the upstream host on each row, and Add mirror for an
// admin, off while database.ignore_settings keeps the mirrors of the database out.
type mirrorList struct {
	Rows      []web.MirrorRow
	AddMirror bool
	AddOff    bool
}

// mirrors registers mirrors-list and client-setup (docs/screens/mirrors-list.md, docs/screens/client-setup.md).
func (p pages) mirrors(mux *http.ServeMux) {
	p.handle(mux, "GET "+mirrorListPath, p.mirrorList)
	p.site.ClientSetup(mux, p.setupCore())
}

func (p pages) mirrorList(w http.ResponseWriter, r *http.Request) {
	out, err := p.mirrorRows(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", "/", err)
		return
	}
	p.site.Render(w, r, "mirrors", 0, out)
}

// mirrorRows reads every mirror and the upstream of each.
func (p pages) mirrorRows(r *http.Request) (mirrorList, error) {
	who, err := p.caller(r)
	if err != nil {
		return mirrorList{}, err
	}
	views, err := p.allMirrors(r, who)
	if err != nil {
		return mirrorList{}, err
	}
	out := mirrorList{Rows: make([]web.MirrorRow, 0, len(views)), AddMirror: p.isAdmin(r),
		AddOff: p.acc.MirrorForm().IgnoreSettings}
	now := time.Now()
	for _, v := range views {
		c, err := p.ops.MirrorConfig(r.Context(), who, v.Name)
		if err != nil {
			return mirrorList{}, err
		}
		out.Rows = append(out.Rows, web.NewMirrorRow(web.MirrorFacts{Name: v.Name, Type: v.Type,
			Upstream: web.Host(c.Upstream), Cooldown: v.Policy.Cooldown, DryRun: v.Policy.DryRun,
			DryRunUntil: v.Policy.DryRunUntil, UpstreamState: v.UpstreamState.State, Since: v.UpstreamState.Since},
			now))
	}
	return out, nil
}

// isAdmin reports whether the person of r is an admin, who may add a mirror (mirrors.write); the core checks the
// role again.
func (p pages) isAdmin(r *http.Request) bool {
	v, ok := p.view(r.Context())
	return ok && v.Role == "admin"
}

// maxMirrorPages bounds the pages of mirrors that one page reads: 20 pages of 500 mirrors.
const maxMirrorPages = 20

// allMirrors returns every mirror, sorted by name.
func (p pages) allMirrors(r *http.Request, who user.Caller) ([]admin.MirrorView, error) {
	var out []admin.MirrorView
	v := url.Values{"limit": {"500"}}
	for range maxMirrorPages {
		// The query holds a limit and the cursor that the core wrote, both of a form that parses.
		q, _ := admin.ParseQuery(v.Encode(), admin.MirrorListParams...)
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

// setupCore is the core of client-setup on the admin port.
func (p pages) setupCore() web.ClientSetupCore {
	return web.ClientSetupCore{
		Mirrors: func(r *http.Request) ([]web.Choice, error) {
			who, err := p.caller(r)
			if err != nil {
				return nil, err
			}
			views, err := p.allMirrors(r, who)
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
		AddMirror: func(r *http.Request) bool { return p.isAdmin(r) && !p.acc.MirrorForm().IgnoreSettings },
		Refusal:   user.Refusal,
	}
}

// setupView is the client setup of the core as the page shows it.
func setupView(s admin.ClientSetup) web.SetupView {
	out := web.SetupView{Mirror: s.Mirror, Type: s.Type, Address: s.RepositoryURL, PullWithoutToken: s.PullWithoutToken,
		CANeeded: s.CA.Needed, Fingerprint: s.CA.SHA256Fingerprint}
	for _, sn := range s.Snippets {
		out.Snippets = append(out.Snippets, web.SetupSnippet{Client: sn.Client, File: sn.File, Content: sn.Content})
	}
	return out
}
