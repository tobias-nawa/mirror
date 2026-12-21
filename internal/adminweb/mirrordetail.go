// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// mirror-detail on the admin port (docs/screens/mirror-detail.md): the mirror with its upstream, its state, and its
// policy with the level of each value, then its entries. updateMirror and deleteMirror need mirrors.write, so only
// an admin gets Edit policy, Edit, and Remove; a mirror of the config file is read only in the core, so it gets none.

// The sources of an effective value (SettingSource of api/openapi.yaml) and the upstream states (UpstreamState).
const (
	sourceDefault    = "default"
	stateUnavailable = "upstream-unavailable"
	stateOK          = "ok"
	levelMirror      = "mirror"
	levelType        = "type"
)

// policyKeys are the keys of the policy rows, in the order of the screen.
var policyKeys = []string{"cooldown", "dry_run", "install_scripts"}

// upstreamLine is the state of the upstream of a mirror on this node.
type upstreamLine struct {
	State       string
	Last, Since time.Time
	Minutes     int
}

// upstreamOf reads the state of an answer of the core; a time that does not parse stays zero, so its text is left
// out.
func upstreamOf(state, last, since string, now time.Time) upstreamLine {
	u := upstreamLine{State: state}
	u.Last, _ = time.Parse(time.RFC3339Nano, last)
	u.Since, _ = time.Parse(time.RFC3339Nano, since)
	if !u.Since.IsZero() {
		u.Minutes = int(max(now.Sub(u.Since), 0) / time.Minute)
	}
	return u
}

// policyRow is one row of the policy: the value of a key, and the level and the source it comes from.
type policyRow struct {
	Key string
	// Cooldown is set for the cooldown, Until for a dry run that ends; Text holds any other value.
	Cooldown time.Duration
	Dry      bool
	Until    time.Time
	Never    bool
	Text     string
	// Level names where the value is set: default, global, the package type, or the mirror; File is set when the
	// config file sets it.
	Level string
	File  bool
}

// policyRows returns the rows of the effective policy of c.
func policyRows(c admin.MirrorConfig) []policyRow {
	var out []policyRow
	for _, key := range policyKeys {
		v, ok := c.Policy[key]
		if !ok {
			continue
		}
		row := policyRow{Key: key, Level: levelText(v, c), File: v.Source == sourceFile}
		switch key {
		case "cooldown":
			row.Cooldown, _ = web.ParseDuration(text(v.Value))
		case "dry_run":
			row.Dry, _ = v.Value.(bool)
			if until, ok := c.Policy["dry_run_until"]; ok && row.Dry {
				row.Never = text(until.Value) == "never"
				row.Until, _ = time.Parse(time.RFC3339, text(until.Value))
			}
		default:
			row.Text = text(v.Value)
		}
		out = append(out, row)
	}
	return out
}

// levelText names the level of v as the screen does: default for a built-in value, the package type, the mirror,
// or global.
func levelText(v admin.MirrorSetting, c admin.MirrorConfig) string {
	switch {
	case v.Source == sourceDefault:
		return sourceDefault
	case v.Level == levelType:
		return c.Type
	case v.Level == levelMirror:
		return c.Name
	}
	return v.Level
}

// text returns a value of the core as a string, and "" for any other type.
func text(v any) string {
	s, _ := v.(string)
	return s
}

// mirrorHead is the part of mirror-detail above the entries.
type mirrorHead struct {
	Name, Type, Path, Upstream string
	Port                       int
	State                      upstreamLine
	// PullWithoutToken is on, and Exposed while the repository port listens on an address that is not loopback.
	PullWithoutToken, Exposed bool
	Policy                    []policyRow
	// FromFile is set for a mirror of the config file; the controls name the keys the person may change.
	FromFile                 bool
	EditPolicy, Edit, Remove bool
}

// mirrorPage is the content of mirror-detail.
type mirrorPage struct {
	Head        mirrorHead
	Mirror      string
	Deny, Allow entrySection
}

// mirrorDetail registers mirror-detail with the changes of its policy and its removal; the entries register their
// own changes.
func (p pages) mirrorDetail(mux *http.ServeMux) {
	p.handle(mux, "GET "+mirrorsPath+"{name}", p.mirrorPage)
	p.handle(mux, "GET "+mirrorsPath+"{name}/policy", p.policyForm)
	p.handle(mux, "POST "+mirrorsPath+"{name}/policy", p.changePolicy)
	p.handle(mux, "GET "+mirrorsPath+"{name}/remove", p.removeForm)
	p.handle(mux, "POST "+mirrorsPath+"{name}/remove", p.removeMirror)
}

// head reads the mirror name: its view for the state of the upstream and its keys for the policy and the levels.
func (p pages) head(r *http.Request, who user.Caller, name string) (mirrorHead, error) {
	v, err := p.ops.GetMirror(r.Context(), who, name)
	if err != nil {
		return mirrorHead{}, err
	}
	c, err := p.ops.MirrorConfig(r.Context(), who, name)
	if err != nil {
		return mirrorHead{}, err
	}
	s := v.UpstreamState
	h := mirrorHead{Name: name, Type: v.Type, Path: v.Path, Upstream: c.Upstream, Port: p.acc.MirrorForm().RepositoryPort,
		State: upstreamOf(s.State, s.LastFetchAt, s.Since, time.Now()), PullWithoutToken: v.PullWithoutToken,
		Policy: policyRows(c), FromFile: len(c.FromFile) > 0}
	h.Exposed = h.PullWithoutToken && p.acc.MirrorForm().OpenRepository
	view, _ := p.view(r.Context())
	// Edit policy needs policy.write, which a security admin has too; Edit and Remove need mirrors.write.
	changeable := !h.FromFile && !p.acc.MirrorForm().IgnoreSettings
	h.EditPolicy = changeable && (view.Role == "admin" || view.Role == "security-admin")
	h.Edit = changeable && view.Role == "admin"
	h.Remove = h.Edit
	return h, nil
}

func (p pages) mirrorPage(w http.ResponseWriter, r *http.Request) {
	name, _, ok := p.mirrorOf(w, r, false)
	if !ok {
		return
	}
	who, err := p.caller(r)
	var h mirrorHead
	if err == nil {
		h, err = p.head(r, who, name)
	}
	if err != nil {
		p.cannotRead(w, r, err)
		return
	}
	out := mirrorPage{Head: h, Mirror: name}
	if out.Deny, out.Allow, err = p.mirrorEntries(r, who, name); err != nil {
		p.cannotRead(w, r, err)
		return
	}
	p.site.Render(w, r, "mirror-detail", 0, out)
}

// cannotRead answers a page that could not be read: a mirror that went away in between gets no such mirror.
func (p pages) cannotRead(w http.ResponseWriter, r *http.Request, err error) {
	if admin.AsProblem(err).Code == admin.ProblemNotFound {
		p.site.Notice(w, r, http.StatusNotFound, web.Message{Key: "mirror-detail.no-such-mirror"}, mirrorsPath)
		return
	}
	p.refused(w, r, "common.cannot-read", "/", err)
}

// back is the path of mirror-detail of name.
func back(name string) string { return mirrorsPath + url.PathEscape(name) }

// removal is the content of the confirmation before a mirror is removed.
type removal struct {
	Name, Path, ETag, Again string
	Refused                 []web.Message
}

// writable reads the keys of the mirror of a form that changes it. A mirror of the config file is read only, so
// it gets a notice and no form.
func (p pages) writable(w http.ResponseWriter, r *http.Request) (string, admin.MirrorConfig, bool) {
	name, _, ok := p.mirrorOf(w, r, false)
	if !ok {
		return "", admin.MirrorConfig{}, false
	}
	who, err := p.caller(r)
	var c admin.MirrorConfig
	if err == nil {
		c, err = p.ops.MirrorConfig(r.Context(), who, name)
	}
	switch {
	case err != nil:
		p.cannotRead(w, r, err)
		return "", c, false
	case len(c.FromFile) > 0:
		p.site.Notice(w, r, http.StatusConflict, web.Message{Key: "mirror-detail.from-file"}, back(name))
		return "", c, false
	}
	return name, c, true
}

func (p pages) removeForm(w http.ResponseWriter, r *http.Request) {
	if name, c, ok := p.writable(w, r); ok {
		p.site.Render(w, r, "mirror-remove", 0, removal{Name: name, Path: c.Path, ETag: c.ETag})
	}
}

func (p pages) removeMirror(w http.ResponseWriter, r *http.Request) {
	name, c, ok := p.writable(w, r)
	if !ok || !readForm(w, r) {
		return
	}
	in := removal{Name: name, Path: c.Path, ETag: r.PostForm.Get("etag"), Again: strings.TrimSpace(r.PostForm.Get("name"))}
	if in.Again != name {
		in.Refused = []web.Message{{Key: "mirror-detail.name-mismatch"}}
		p.site.Render(w, r, "mirror-remove", http.StatusBadRequest, in)
		return
	}
	who, err := p.caller(r)
	if err == nil {
		err = p.ops.DeleteMirror(r.Context(), who, name, etag(r.PostForm))
	}
	if err != nil {
		status, detail := user.Refusal(err)
		in.Refused = []web.Message{{Key: "mirror-detail.not-removed", Args: []string{"reason", detail}}}
		p.site.Render(w, r, "mirror-remove", status, in)
		return
	}
	web.SeeOther(w, mirrorsPath[:len(mirrorsPath)-1])
}
