// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userweb

import (
	"net/http"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// mirror-detail on the user port (docs/screens/mirror-detail.md): the mirror as a client sees it, read only, without
// the upstream address, the cache, and the levels of the policy. No operation of the user side reads the deny and
// allow entries, so the page has none.

// mirrorDetail is the content of mirror-detail on the user port.
type mirrorDetail struct {
	user.MirrorView
	Port    int
	Last    time.Time
	Since   time.Time
	Minutes int
	// Exposed is set while pulls need no token and the repository port listens on an address that is not loopback.
	Exposed  bool
	Cooldown time.Duration
	Until    time.Time
}

// registerDetail registers mirror-detail.
func (p mirrorPages) registerDetail(mux *http.ServeMux) {
	mux.Handle("GET "+mirrorsPath+"/{name}", p.site.Require(http.HandlerFunc(p.detail)))
}

func (p mirrorPages) detail(w http.ResponseWriter, r *http.Request) {
	who, err := caller(p.acc, r)
	var v user.MirrorView
	if err == nil {
		v, err = p.ops.GetMirror(r.Context(), who, r.PathValue("name"))
	}
	switch {
	case err != nil && user.AsProblem(err).Code == user.ProblemNotFound:
		p.site.Notice(w, r, http.StatusNotFound, web.Message{Key: "mirror-detail.no-such-mirror"}, mirrorsPath)
		return
	case err != nil:
		status, detail := user.Refusal(err)
		p.site.Notice(w, r, status, web.Message{Key: "common.cannot-read", Args: []string{"reason", detail}}, "/")
		return
	}
	now := time.Now
	if p.now != nil {
		now = p.now
	}
	form := p.acc.MirrorForm()
	out := mirrorDetail{MirrorView: v, Port: form.RepositoryPort, Exposed: v.PullWithoutToken && form.OpenRepository}
	out.Last, _ = time.Parse(time.RFC3339Nano, v.UpstreamState.LastFetchAt)
	out.Since, _ = time.Parse(time.RFC3339Nano, v.UpstreamState.Since)
	if !out.Since.IsZero() {
		out.Minutes = int(max(now().Sub(out.Since), 0) / time.Minute)
	}
	out.Cooldown, _ = web.ParseDuration(v.Policy.Cooldown)
	out.Until, _ = time.Parse(time.RFC3339, v.Policy.DryRunUntil)
	p.site.Render(w, r, "mirror-detail", 0, out)
}
