// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// The form that adds a mirror and the form that changes the keys of one outside its policy
// (docs/screens/mirror-add.md; Edit of docs/screens/mirror-detail.md). Both are for an admin, who has
// mirrors.write; the core checks the scope again and runs every rule of the config file and the test request of the
// upstream. Without a script the rows of a package type show after the type is chosen with a GET of the form.

// addUntilForm is the form of the end of a dry run in the form: a date and a time in UTC.
const addUntilForm = "2006-01-02 15:04"

// withoutCooldown are the package types without a cooldown and a dry run (docs/screens/mirror-add.md).
var withoutCooldown = []string{"oci", "rpm", "apt", "apk", "pacman"}

// mirrorInput is what the form of a mirror holds.
type mirrorInput struct {
	Type, Name, Upstream, PrivateHost, CAPEM       string
	PrivateHostReason, PrivateHostOwner            string
	PlainHTTP, PullWithoutToken                    bool
	PlainHTTPReason, PlainHTTPOwner                string
	PullReason, PullOwner                          string
	Cooldown, CooldownUnit                         string
	DryRun, DryRunUntil, DryRunReason, DryRunOwner string
	InstallScripts, Reason                         string
}

// mirrorFormPage is the content of the form of a new mirror or of the change of one.
type mirrorFormPage struct {
	Form user.MirrorForm
	In   mirrorInput
	// Chosen is set when the type is one of Form.Types: the rest of the form shows.
	Chosen, Cooldown, NPM bool
	// Edit is set on the change of a mirror; ETag is the version of its keys, and InFile is set for a mirror of the
	// config file, whose keys change there only.
	Edit   bool
	ETag   string
	InFile bool
	// Port is the repository port that the path of the mirror is served on.
	Port string
	// The reasons and owners of the defaults that the form opens.
	PrivateHostPair, PlainHTTPPair, PullPair, DryRunPair openedPair
	// Errs are the messages of the core by the field they name; Refused is the line of the rest.
	Errs    map[string]string
	Refused []web.Message
}

// openedPair is the reason and the owner of one key that opens a strict default; ID names its fields.
type openedPair struct {
	ID, Reason, Owner string
	Off               bool
}

func (p pages) mirrorAdd(mux *http.ServeMux) {
	p.handle(mux, "GET "+mirrorsPath+"new", p.adminOnly(p.mirrorNewForm))
	p.handle(mux, "POST /mirrors", p.adminOnly(p.mirrorCreate))
	p.handle(mux, "GET "+mirrorsPath+"{name}/edit", p.adminOnly(p.mirrorEditForm))
	p.handle(mux, "POST "+mirrorsPath+"{name}/edit", p.adminOnly(p.mirrorUpdate))
}

// adminOnly answers 403 to a person who is not an admin: only an admin has mirrors.write.
func (p pages) adminOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if v, ok := p.view(r.Context()); !ok || v.Role != "admin" {
			p.site.Notice(w, r, http.StatusForbidden, web.Message{Key: "mirror-add.admin-only"}, "/mirrors")
			return
		}
		h(w, r)
	}
}

// addFormPage returns the page of in with the settings of the form.
func (p pages) addFormPage(r *http.Request, in mirrorInput) mirrorFormPage {
	f := p.acc.MirrorForm()
	if in.Owner() == "" {
		in.setOwner(p.viewer(r))
	}
	page := mirrorFormPage{Form: f, In: in, Chosen: slices.Contains(f.Types, in.Type),
		Port: strconv.Itoa(f.RepositoryPort)}
	page.Cooldown = page.Chosen && !slices.Contains(withoutCooldown, in.Type)
	page.NPM = in.Type == "npm"
	page.pairs(f.IgnoreSettings)
	return page
}

// pairs fills the reasons and owners of the opened defaults from the input; off turns their fields off.
func (page *mirrorFormPage) pairs(off bool) {
	in := page.In
	page.PrivateHostPair = openedPair{"private_host", in.PrivateHostReason, in.PrivateHostOwner, off}
	page.PlainHTTPPair = openedPair{"plain_http", in.PlainHTTPReason, in.PlainHTTPOwner, off}
	page.PullPair = openedPair{"pull", in.PullReason, in.PullOwner, off}
	page.DryRunPair = openedPair{"dry_run", in.DryRunReason, in.DryRunOwner, off}
}

func (p pages) mirrorNewForm(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	in := mirrorInput{Type: q.Get("type"), Name: q.Get("name"), Upstream: q.Get("upstream"), CooldownUnit: "d"}
	p.site.Render(w, r, "mirror-add", 0, p.addFormPage(r, in))
}

func (p pages) mirrorCreate(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	in := readMirrorInput(r.PostForm)
	page := p.addFormPage(r, in)
	who, err := p.caller(r)
	if err == nil {
		_, err = p.ops.CreateMirror(r.Context(), who, func(req *admin.MirrorCreate) error {
			k, err := in.keys(page.Cooldown)
			*req = admin.MirrorCreate{Name: in.Name, Keys: k}
			return err
		})
	}
	if err == nil {
		web.SeeOther(w, mirrorsPath+url.PathEscape(in.Name))
		return
	}
	p.renderMirrorRefused(w, r, "mirror-add", page, err)
}

func (p pages) mirrorEditForm(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	c, err := p.readMirrorConfig(r, name)
	if err != nil {
		p.refused(w, r, "common.cannot-read", "/mirrors", err)
		return
	}
	p.site.Render(w, r, "mirror-add", 0, p.addEditPage(r, c, configInput(c)))
}

func (p pages) mirrorUpdate(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	name := r.PathValue("name")
	c, err := p.readMirrorConfig(r, name)
	if err != nil {
		p.refused(w, r, "common.cannot-read", "/mirrors", err)
		return
	}
	in := readMirrorInput(r.PostForm)
	in.Type, in.Name = c.Type, c.Name
	who, err := p.caller(r)
	if err == nil {
		_, err = p.ops.UpdateMirror(r.Context(), who, name, etag(r.PostForm), func(req *admin.MirrorPatch) error {
			*req = upstreamPatch(configInput(c), in)
			return nil
		})
	}
	if err == nil {
		web.SeeOther(w, mirrorsPath+url.PathEscape(name))
		return
	}
	page := p.addEditPage(r, c, in)
	// The form keeps the version it was read with, so a reload after a change in between is refused again.
	page.ETag = r.PostForm.Get("etag")
	p.renderMirrorRefused(w, r, "mirror-add", page, err)
}

// readMirrorConfig reads every key of the mirror name as the person of the session.
func (p pages) readMirrorConfig(r *http.Request, name string) (admin.MirrorConfig, error) {
	who, err := p.caller(r)
	if err != nil {
		return admin.MirrorConfig{}, err
	}
	return p.ops.MirrorConfig(r.Context(), who, name)
}

// addEditPage returns the page of the change of the mirror c with the input in.
func (p pages) addEditPage(r *http.Request, c admin.MirrorConfig, in mirrorInput) mirrorFormPage {
	page := p.addFormPage(r, in)
	page.Edit, page.ETag, page.InFile = true, c.ETag, len(c.FromFile) > 0
	page.Cooldown, page.NPM = false, false
	page.pairs(page.Form.IgnoreSettings || page.InFile)
	return page
}

// renderMirrorRefused renders page with the refusal of err: a message of the core that names a field goes under it, the
// rest into one line.
func (p pages) renderMirrorRefused(w http.ResponseWriter, r *http.Request, name string, page mirrorFormPage, err error) {
	status, detail := user.Refusal(err)
	page.Errs = map[string]string{}
	for _, e := range admin.AsProblem(err).Errors {
		if slices.Contains(addFormFields, e.Pointer) {
			page.Errs[e.Pointer] = e.Message
		}
	}
	if len(page.Errs) == 0 {
		page.Refused = []web.Message{{Key: "mirror-add.not-saved", Args: []string{"reason", detail}}}
	}
	p.site.Render(w, r, name, status, page)
}

// addFormFields are the pointers of the fields that the form shows a message under.
var addFormFields = []string{"/name", "/type", "/upstream", "/upstream_private_host", "/upstream_ca_pem",
	"/upstream_plain_http", "/pull_without_token", "/policy/cooldown", "/policy/dry_run", "/policy/dry_run_until",
	"/policy/install_scripts", "/policy/reason"}

// readMirrorInput reads the form of a mirror. Every text is trimmed but the certificates.
func readMirrorInput(f url.Values) mirrorInput {
	get := func(k string) string { return strings.TrimSpace(f.Get(k)) }
	return mirrorInput{Type: get("type"), Name: get("name"), Upstream: get("upstream"),
		PrivateHost: get("private_host"), CAPEM: strings.ReplaceAll(f.Get("ca_pem"), "\r\n", "\n"),
		PrivateHostReason: get("private_host_reason"), PrivateHostOwner: get("private_host_owner"),
		PlainHTTP: f.Get("plain_http") == "1", PlainHTTPReason: get("plain_http_reason"),
		PlainHTTPOwner: get("plain_http_owner"), PullWithoutToken: f.Get("pull_without_token") == "1",
		PullReason: get("pull_reason"), PullOwner: get("pull_owner"), Cooldown: get("cooldown"),
		CooldownUnit: get("cooldown_unit"), DryRun: get("dry_run"), DryRunUntil: get("dry_run_until"),
		DryRunReason: get("dry_run_reason"), DryRunOwner: get("dry_run_owner"),
		InstallScripts: get("install_scripts"), Reason: get("reason")}
}

// configInput returns the form of the keys of the mirror c that the change of a mirror shows.
func configInput(c admin.MirrorConfig) mirrorInput {
	return mirrorInput{Type: c.Type, Name: c.Name, Upstream: c.Upstream, PrivateHost: c.UpstreamPrivateHost,
		CAPEM: c.UpstreamCAPEM, PrivateHostReason: c.UpstreamPrivateHostReason,
		PrivateHostOwner: c.UpstreamPrivateHostOwner, PlainHTTP: c.UpstreamPlainHTTP,
		PlainHTTPReason: c.UpstreamPlainHTTPReason, PlainHTTPOwner: c.UpstreamPlainHTTPOwner,
		PullWithoutToken: c.PullWithoutToken, PullReason: c.PullWithoutTokenReason,
		PullOwner: c.PullWithoutTokenOwner}
}

// Owner returns the first owner the form holds.
func (in mirrorInput) Owner() string {
	for _, o := range []string{in.PrivateHostOwner, in.PlainHTTPOwner, in.PullOwner, in.DryRunOwner} {
		if o != "" {
			return o
		}
	}
	return ""
}

// setOwner fills every owner field with name, the person of the session, as the starting value.
func (in *mirrorInput) setOwner(name string) {
	in.PrivateHostOwner, in.PlainHTTPOwner, in.PullOwner, in.DryRunOwner = name, name, name, name
}

// upstreamKeys returns the keys of the upstream and the repository port that in sets, each opened default with its
// reason and owner. A pair is sent only with its key: the core refuses a pair of a key that is off.
func (in mirrorInput) upstreamKeys() map[string]any {
	k := map[string]any{"upstream": in.Upstream}
	put := func(key, v string) {
		if v != "" {
			k[key] = v
		}
	}
	if in.PrivateHost != "" {
		k["upstream_private_host"] = in.PrivateHost
		put("upstream_private_host_reason", in.PrivateHostReason)
		put("upstream_private_host_owner", in.PrivateHostOwner)
	}
	put("upstream_ca_pem", in.CAPEM)
	if in.PlainHTTP {
		k["upstream_plain_http"] = true
		put("upstream_plain_http_reason", in.PlainHTTPReason)
		put("upstream_plain_http_owner", in.PlainHTTPOwner)
	}
	if in.PullWithoutToken {
		k["pull_without_token"] = true
		put("pull_without_token_reason", in.PullReason)
		put("pull_without_token_owner", in.PullOwner)
	}
	return k
}

// keys returns the keys of a new mirror. A policy key is set only when the form overrides the levels above;
// withCooldown is false for a package type without a cooldown and a dry run.
func (in mirrorInput) keys(withCooldown bool) (admin.MirrorKeys, error) {
	k := admin.MirrorKeys(in.upstreamKeys())
	k["type"] = in.Type
	if withCooldown {
		if err := in.dryRunKeys(k); err != nil {
			return nil, err
		}
		if in.Cooldown != "" {
			k["policy.cooldown"] = in.Cooldown + in.CooldownUnit
		}
	}
	if in.InstallScripts != "" && in.Type == "npm" {
		k["policy.install_scripts"] = in.InstallScripts
	}
	if in.Reason != "" {
		k["policy.reason"] = in.Reason
	}
	return k, nil
}

// dryRunKeys puts the dry run of the form into k: off, until a time in UTC, or never with its reason and owner.
// Inherited sets nothing.
func (in mirrorInput) dryRunKeys(k admin.MirrorKeys) error {
	switch in.DryRun {
	case "off":
		k["policy.dry_run"] = false
	case "until":
		t, err := time.ParseInLocation(addUntilForm, in.DryRunUntil, time.UTC)
		if err != nil {
			return admin.NewProblem(admin.ProblemInvalidRequest, "dry run until: a date and a time in UTC, such as "+
				"2026-12-31 00:00")
		}
		k["policy.dry_run"], k["policy.dry_run_until"] = true, t.Format(time.RFC3339)
	case "never":
		k["policy.dry_run"], k["policy.dry_run_until"] = true, "never"
		if in.DryRunReason != "" {
			k["policy.dry_run_until_reason"] = in.DryRunReason
		}
		if in.DryRunOwner != "" {
			k["policy.dry_run_until_owner"] = in.DryRunOwner
		}
	}
	return nil
}

// upstreamPatch returns the merge patch from the keys old to the form next: a changed value is set, a value the form
// emptied or turned off is removed, and an unchanged one is left out.
func upstreamPatch(old, next mirrorInput) admin.MirrorPatch {
	was, now := old.upstreamKeys(), next.upstreamKeys()
	out := admin.MirrorPatch{Set: admin.MirrorKeys{}}
	for key, v := range now {
		if was[key] != v {
			out.Set[key] = v
		}
	}
	for key := range was {
		if _, kept := now[key]; !kept {
			out.Null = append(out.Null, key)
		}
	}
	slices.Sort(out.Null)
	return out
}
