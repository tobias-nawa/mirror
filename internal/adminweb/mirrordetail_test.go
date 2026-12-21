// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// detailOps are the fakes of mirror-detail with the entries of one mirror.
type detailOps struct {
	*fakeOps
	deny []admin.EntryView
}

func (o detailOps) ListEntries(_ context.Context, _ admin.Caller, list admin.EntryList, q admin.Query) (
	admin.EntryPage, error) {
	if typ, _ := q.Text("type", 64, nil); typ != "" || list == admin.AllowList {
		return admin.EntryPage{}, nil
	}
	return admin.EntryPage{Items: o.deny}, nil
}

// detailFixture is the mirror npm-main of the database with its keys, and the changes the fakes got.
type detailFixture struct {
	acc     *fakeAccount
	ops     *fakeOps
	view    admin.MirrorView
	config  admin.MirrorConfig
	patches []admin.MirrorPatch
	ifMatch []string
	removed []string
	err     error
}

func newDetail() *detailFixture {
	f := &detailFixture{acc: &fakeAccount{}, ops: &fakeOps{}}
	f.acc.mirrors.form = user.MirrorForm{RepositoryPort: 6477}
	f.view = admin.MirrorView{Name: "npm-main", Type: "npm", Path: "/npm/npm-main/"}
	f.view.UpstreamState.State, f.view.UpstreamState.LastFetchAt = "ok", "2026-12-18T11:58:00Z"
	f.config = admin.MirrorConfig{Name: "npm-main", Type: "npm", Path: "/npm/npm-main/",
		Upstream: "https://registry.example/<b>", ETag: `"c1"`, Policy: map[string]admin.MirrorSetting{
			"cooldown":        {Value: "3d", Source: "file", Level: "global"},
			"dry_run":         {Value: false, Source: "default", Level: "global"},
			"install_scripts": {Value: "flag", Source: "default", Level: "global"},
		}}
	f.ops.mirrors = fakeMirrors{
		get: func(string) (admin.MirrorView, error) { return f.view, f.err },
		config: func(string) (admin.MirrorConfig, error) {
			return f.config, nil
		},
		update: func(_ string, ifMatch []string, patch admin.MirrorPatch, bodyErr error) (admin.MirrorConfig, error) {
			f.patches, f.ifMatch = append(f.patches, patch), ifMatch
			return admin.MirrorConfig{}, errors.Join(bodyErr, f.err)
		},
		remove: func(name string, ifMatch []string) error {
			f.removed, f.ifMatch = append(f.removed, name), ifMatch
			return f.err
		},
		settings: func() (admin.SettingsView, error) { return admin.SettingsView{ETag: `"s1"`}, nil },
	}
	return f
}

// handler returns the admin web UI on the fakes for bob with role.
func (f *detailFixture) handler(t *testing.T, role string) http.Handler {
	t.Helper()
	ops := detailOps{fakeOps: f.ops, deny: []admin.EntryView{{ID: "12", Mirror: "npm-main", Package: "axios",
		Version: "1.14.1", Reason: "malicious", Source: "database"}}}
	h, err := Handler(Options{Sessions: fakeSessions{state: ready}, Account: f.acc, Ops: ops, Text: catalog(t),
		Version: "0.4.0", Viewer: func(context.Context) (user.Viewer, bool) {
			return user.Viewer{Name: "bob", Role: role}, true
		}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestMirrorDetailHead(t *testing.T) {
	f := newDetail()
	admins := f.handler(t, "admin")
	expect(t, "an admin", do(admins, http.MethodGet, "/mirrors/npm-main", nil), http.StatusOK,
		"Mirrors &gt; npm-main", "/npm/npm-main/", "repository port <bdi>6477</bdi>",
		`href="/client-setup?mirror=npm-main"`, "https://registry.example/&lt;b&gt;", "last fetch <bdi>2026-12-18 11:58 UTC",
		"required", "3 d", "global, config file", ">default<", "flag", `href="/mirrors/npm-main/policy"`,
		`href="/mirrors/npm-main/edit"`, `href="/mirrors/npm-main/remove"`, "Deny entries <bdi>1</bdi>")
	w := do(f.handler(t, "security-admin"), http.MethodGet, "/mirrors/npm-main", nil)
	expect(t, "a security admin", w, http.StatusOK, "Deny entries", `href="/mirrors/npm-main/policy"`)
	for _, control := range []string{"/npm-main/edit\"", "/npm-main/remove\""} {
		if strings.Contains(w.Body.String(), control) {
			t.Errorf("a security admin gets %s, which needs mirrors.write", control)
		}
	}

	f.config.FromFile = []string{"type", "upstream"}
	f.view.PullWithoutToken, f.acc.mirrors.form.OpenRepository = true, true
	f.view.UpstreamState.State, f.view.UpstreamState.Since = "upstream-unavailable", "2026-12-18T11:48:00Z"
	w = do(admins, http.MethodGet, "/mirrors/npm-main", nil)
	expect(t, "a mirror of the file", w, http.StatusOK, "! not required", "! <span class=\"label\">Upstream state",
		"upstream-unavailable since <bdi>2026-12-18 11:48 UTC</bdi>")
	if strings.Contains(w.Body.String(), "/npm-main/remove\"") {
		t.Error("a mirror of the file has Remove")
	}
	f.config.FromFile, f.view.UpstreamState.State = nil, "no-request"
	f.acc.mirrors.form.IgnoreSettings, f.acc.mirrors.form.OpenRepository = true, false
	w = do(admins, http.MethodGet, "/mirrors/npm-main", nil)
	expect(t, "no request yet", w, http.StatusOK, "no request yet", ">not required<")
	if strings.Contains(w.Body.String(), "! not required") {
		t.Error("pulls without a token on a loopback repository port are marked")
	}
	if strings.Contains(w.Body.String(), "/npm-main/edit") {
		t.Error("database.ignore_settings leaves Edit")
	}
	f.err = admin.NewProblem(admin.ProblemNotFound, "gone")
	expect(t, "a mirror gone in between", do(admins, http.MethodGet, "/mirrors/npm-main", nil),
		http.StatusNotFound, "no such mirror")
	f.err = errors.New("database")
	expect(t, "a mirror that cannot be read", do(admins, http.MethodGet, "/mirrors/npm-main", nil),
		http.StatusInternalServerError, "cannot read")
	f.err, f.acc.noCaller = nil, true
	expect(t, "no session", do(admins, http.MethodGet, "/mirrors/npm-main", nil), http.StatusUnauthorized)
}

func TestMirrorDetailConfigUnread(t *testing.T) {
	f := newDetail()
	f.ops.mirrors.config = func(string) (admin.MirrorConfig, error) {
		return admin.MirrorConfig{}, admin.NewProblem(admin.ProblemForbidden, "settings.read")
	}
	h := f.handler(t, "admin")
	expect(t, "the keys cannot be read", do(h, http.MethodGet, "/mirrors/npm-main", nil), http.StatusForbidden,
		"cannot read")
	expect(t, "the form cannot be read", do(h, http.MethodGet, "/mirrors/npm-main/policy", nil),
		http.StatusForbidden)
	f = newDetail()
	f.ops.mirrors.settings = func() (admin.SettingsView, error) {
		return admin.SettingsView{}, admin.NewProblem(admin.ProblemForbidden, "settings.read")
	}
	expect(t, "the settings cannot be read", do(f.handler(t, "admin"), http.MethodGet, "/mirrors/npm-main/policy",
		nil), http.StatusForbidden, "cannot read")
}

func TestMirrorPolicyForm(t *testing.T) {
	f := newDetail()
	f.config.Policy["cooldown"] = admin.MirrorSetting{Value: "12h", Source: "database", Level: "mirror"}
	f.config.Policy["dry_run"] = admin.MirrorSetting{Value: true, Source: "database", Level: "mirror"}
	f.config.Policy["dry_run_until"] = admin.MirrorSetting{Value: "2026-12-31T00:00:00Z", Source: "database",
		Level: "mirror"}
	h := f.handler(t, "admin")
	expect(t, "the form", do(h, http.MethodGet, "/mirrors/npm-main/policy", nil), http.StatusOK,
		`name="etag" value="&#34;s1&#34;"`, `name="cooldown" value="12"`, `value="h" selected`,
		`value="until" checked`, `value="2026-12-31 00:00"`, `value="flag" selected`, ">npm-main<")
	f.config.Policy["dry_run_until"] = admin.MirrorSetting{Value: "never", Source: "database", Level: "mirror"}
	expect(t, "a dry run without an end", do(h, http.MethodGet, "/mirrors/npm-main/policy", nil), http.StatusOK,
		`value="never" checked`)
	f.config.FromFile = []string{"type"}
	expect(t, "a mirror of the file", do(h, http.MethodGet, "/mirrors/npm-main/policy", nil), http.StatusConflict,
		"config file")
	expect(t, "no such mirror", do(newDetail().handlerUnknown(t), http.MethodGet, "/mirrors/gone/policy", nil),
		http.StatusNotFound, "no such mirror")
}

// handlerUnknown returns a handler whose settings hold no mirror.
func (f *detailFixture) handlerUnknown(t *testing.T) http.Handler {
	t.Helper()
	f.ops.mirrors.config = func(string) (admin.MirrorConfig, error) {
		return admin.MirrorConfig{}, admin.NewProblem(admin.ProblemNotFound, "no mirror")
	}
	return f.handler(t, "admin")
}

func TestMirrorPolicyChanges(t *testing.T) {
	tests := []struct {
		name string
		form url.Values
		set  map[string]any
		null []string
	}{
		{"a shorter cooldown and a dry run", url.Values{"cooldown": {"1"}, "unit": {"d"}, "dry_run": {"until"},
			"until": {"2026-12-31 00:00"}, "install_scripts": {"block"}, "reason": {"<lab>"}},
			map[string]any{"policy.cooldown": "1d", "policy.dry_run": true,
				"policy.dry_run_until": "2026-12-31T00:00:00Z", "policy.install_scripts": "block",
				"policy.reason": "<lab>"}, nil},
		{"a dry run without an end", url.Values{"dry_run": {"never"}, "never_reason": {"lab"}, "owner": {"bob"},
			"install_scripts": {"flag"}},
			map[string]any{"policy.dry_run": true, "policy.dry_run_until": "never",
				"policy.dry_run_until_reason": "lab", "policy.dry_run_until_owner": "bob"}, nil},
	}
	for _, tt := range tests {
		f := newDetail()
		w := do(f.handler(t, "admin"), http.MethodPost, "/mirrors/npm-main/policy", withETag(tt.form))
		expect(t, tt.name, w, http.StatusSeeOther)
		if len(f.patches) != 1 || !sameKeys(f.patches[0].Set, tt.set) || !slices.Equal(f.patches[0].Null, tt.null) ||
			!slices.Equal(f.ifMatch, []string{`"c1"`}) || w.Header().Get("Location") != "/mirrors/npm-main" {
			t.Errorf("%s: %+v %v", tt.name, f.patches, f.ifMatch)
		}
	}
}

// withETag returns form with the ETag of the fixture.
func withETag(form url.Values) url.Values {
	form.Set("etag", `"c1"`)
	return form
}

func sameKeys(got admin.MirrorKeys, want map[string]any) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

func TestMirrorPolicyBackToDefault(t *testing.T) {
	f := newDetail()
	f.config.Policy["cooldown"] = admin.MirrorSetting{Value: "1d", Source: "database", Level: "mirror"}
	f.config.Policy["dry_run"] = admin.MirrorSetting{Value: true, Source: "database", Level: "mirror"}
	f.config.Policy["dry_run_until"] = admin.MirrorSetting{Value: "never", Source: "database", Level: "mirror"}
	h := f.handler(t, "admin")
	expect(t, "back to the levels above", do(h, http.MethodPost, "/mirrors/npm-main/policy",
		withETag(url.Values{"cooldown": {""}, "dry_run": {"off"}, "install_scripts": {"flag"}})), http.StatusSeeOther)
	want := []string{"policy.cooldown", "policy.dry_run_until", "policy.dry_run_until_owner",
		"policy.dry_run_until_reason"}
	if len(f.patches) != 1 || !slices.Equal(f.patches[0].Null, want) ||
		!sameKeys(f.patches[0].Set, map[string]any{"policy.dry_run": false}) {
		t.Errorf("the patch: %+v", f.patches)
	}
	f.patches = nil
	expect(t, "from never to a time", do(h, http.MethodPost, "/mirrors/npm-main/policy",
		withETag(url.Values{"cooldown": {"1"}, "unit": {"d"}, "dry_run": {"until"}, "until": {"2027-01-31 00:00"},
			"install_scripts": {"flag"}})), http.StatusSeeOther)
	if len(f.patches) != 1 || !slices.Equal(f.patches[0].Null, []string{"policy.dry_run_until_owner",
		"policy.dry_run_until_reason"}) || !sameKeys(f.patches[0].Set,
		map[string]any{"policy.dry_run_until": "2027-01-31T00:00:00Z"}) {
		t.Errorf("the patch: %+v", f.patches)
	}
}

func TestMirrorPolicyRefused(t *testing.T) {
	f := newDetail()
	h := f.handler(t, "admin")
	same := url.Values{"cooldown": {""}, "dry_run": {"off"}, "install_scripts": {"flag"}}
	expect(t, "no change", do(h, http.MethodPost, "/mirrors/npm-main/policy", withETag(same)), http.StatusSeeOther)
	for name, form := range map[string]url.Values{
		"a cooldown that is no number": {"cooldown": {"soon"}, "unit": {"d"}, "dry_run": {"off"}},
		"a cooldown in weeks":          {"cooldown": {"1"}, "unit": {"w"}, "dry_run": {"off"}},
		"an end that is no time":       {"dry_run": {"until"}, "until": {"tomorrow"}},
		"no dry run choice":            {"dry_run": {"maybe"}},
		"install scripts of no kind":   {"dry_run": {"off"}, "install_scripts": {"<run>"}},
	} {
		expect(t, name, do(h, http.MethodPost, "/mirrors/npm-main/policy", withETag(form)), http.StatusBadRequest,
			"not changed:")
	}
	if len(f.patches) != 0 {
		t.Errorf("a refused form reached the core: %+v", f.patches)
	}
	change := url.Values{"cooldown": {"1"}, "unit": {"d"}, "dry_run": {"off"}, "reason": {"lab"}}
	f.err = admin.NewProblem(admin.ProblemPreconditionFailed, "the mirror <changed>")
	expect(t, "a stale ETag", do(h, http.MethodPost, "/mirrors/npm-main/policy", withETag(change)),
		http.StatusPreconditionFailed, "not changed: <bdi>the mirror &lt;changed&gt;</bdi>", `value="1"`)
	f.err = admin.NewProblem(admin.ProblemForbidden, "policy.write")
	expect(t, "a security admin", do(f.handler(t, "security-admin"), http.MethodPost, "/mirrors/npm-main/policy",
		withETag(change)), http.StatusForbidden, "not changed:")
	f.err, f.acc.noCaller = nil, true
	expect(t, "no session", do(h, http.MethodPost, "/mirrors/npm-main/policy", withETag(change)),
		http.StatusUnauthorized)
	big := url.Values{"reason": {strings.Repeat("x", 70<<10)}}
	f.acc.noCaller = false
	for _, target := range []string{"/mirrors/npm-main/policy", "/mirrors/npm-main/remove"} {
		expect(t, "a large form to "+target, do(h, http.MethodPost, target, big), http.StatusBadRequest)
	}
}

func TestMirrorRemove(t *testing.T) {
	f := newDetail()
	h := f.handler(t, "admin")
	expect(t, "the confirmation", do(h, http.MethodGet, "/mirrors/npm-main/remove", nil), http.StatusOK,
		"<bdi>/npm/npm-main/</bdi> answers not-found", "blobs only <bdi>npm-main</bdi> uses", `name="etag" value="&#34;c1&#34;"`,
		"Name again")
	expect(t, "another name", do(h, http.MethodPost, "/mirrors/npm-main/remove",
		withETag(url.Values{"name": {"<npm>"}})), http.StatusBadRequest, "the name does not match", `value="&lt;npm&gt;"`)
	if len(f.removed) != 0 {
		t.Errorf("a wrong name reached the core: %v", f.removed)
	}
	w := do(h, http.MethodPost, "/mirrors/npm-main/remove", withETag(url.Values{"name": {" npm-main "}}))
	expect(t, "the removal", w, http.StatusSeeOther)
	if w.Header().Get("Location") != "/mirrors" || !slices.Equal(f.removed, []string{"npm-main"}) ||
		!slices.Equal(f.ifMatch, []string{`"c1"`}) {
		t.Errorf("the removal: %v %v %v", w.Header(), f.removed, f.ifMatch)
	}
	f.err = admin.NewProblem(admin.ProblemPreconditionFailed, "the mirror changed")
	expect(t, "a stale ETag", do(h, http.MethodPost, "/mirrors/npm-main/remove",
		withETag(url.Values{"name": {"npm-main"}})), http.StatusPreconditionFailed, "not removed: <bdi>the mirror changed")
	f.err = nil
	f.config.FromFile = []string{"type"}
	expect(t, "a mirror of the file", do(h, http.MethodPost, "/mirrors/npm-main/remove",
		url.Values{"name": {"npm-main"}}), http.StatusConflict, "config file")
}

func TestMirrorDetailHelpers(t *testing.T) {
	c := admin.MirrorConfig{Name: "npm-main", Type: "npm"}
	for v, want := range map[admin.MirrorSetting]string{
		{Source: "default", Level: "global"}:  "default",
		{Source: "file", Level: "type"}:       "npm",
		{Source: "database", Level: "mirror"}: "npm-main",
		{Source: "file", Level: "global"}:     "global",
	} {
		if got := levelText(v, c); got != want {
			t.Errorf("levelText(%+v) = %q, want %q", v, got, want)
		}
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	if u := upstreamOf("upstream-unavailable", "", "2026-12-18T11:48:00Z", now); u.Minutes != 12 || !u.Last.IsZero() {
		t.Errorf("upstreamOf = %+v", u)
	}
}
