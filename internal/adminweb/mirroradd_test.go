// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// addFakes returns the fakes of the mirror forms: the core records the request of a new mirror and the patch of a
// change, and answers err.
type addFakes struct {
	created admin.MirrorCreate
	patch   admin.MirrorPatch
	ifMatch []string
	err     error
	conf    admin.MirrorConfig
}

func (a *addFakes) handler(t *testing.T, role string, form user.MirrorForm) http.Handler {
	t.Helper()
	ops := &fakeOps{mirrors: fakeMirrors{
		config: func(string) (admin.MirrorConfig, error) { return a.conf, nil },
		create: func(req admin.MirrorCreate, bodyErr error) (admin.MirrorConfig, error) {
			a.created = req
			if bodyErr != nil {
				return admin.MirrorConfig{}, bodyErr
			}
			return admin.MirrorConfig{}, a.err
		},
		update: func(_ string, ifMatch []string, patch admin.MirrorPatch, _ error) (admin.MirrorConfig, error) {
			a.patch, a.ifMatch = patch, ifMatch
			return admin.MirrorConfig{}, a.err
		},
	}}
	return pagesHandler(t, role, &fakeAccount{mirrors: fakeMirrors{form: form}}, ops)
}

var addForm = user.MirrorForm{Types: []string{"go", "npm", "oci"}, RepositoryPort: 6477}

func TestMirrorAddForm(t *testing.T) {
	a := &addFakes{}
	h := a.handler(t, "admin", addForm)
	for _, c := range []struct {
		name, target string
		texts        []string
	}{
		{"empty", "/mirrors/new", []string{"Add mirror", `<option value="">choose</option>`, "Choose"}},
		{"npm", "/mirrors/new?type=npm&name=npm-main", []string{`name="type" value="npm"`, "/npm/npm-main/",
			"repository port <bdi>6477</bdi>", `name="dry_run" value="until"`, `name="install_scripts"`,
			`name="pull_owner" value="bob"`}},
		{"oci", "/mirrors/new?type=oci", []string{"none for this package type", "/oci/&lt;name&gt;/"}},
		{"escaped", "/mirrors/new?type=go&upstream=%22%3E%3Cscript%3E", []string{`value="&#34;&gt;&lt;script&gt;"`}},
	} {
		expect(t, c.name, do(h, http.MethodGet, c.target, nil), http.StatusOK, c.texts...)
	}
	if w := do(h, http.MethodGet, "/mirrors/new?type=oci", nil); strings.Contains(w.Body.String(), `name="cooldown"`) {
		t.Error("an oci mirror has a cooldown field")
	}
	off := a.handler(t, "admin", user.MirrorForm{Types: addForm.Types, IgnoreSettings: true})
	expect(t, "ignore settings", do(off, http.MethodGet, "/mirrors/new?type=go", nil), http.StatusOK,
		"off: database.ignore_settings = true", `type="submit" disabled`)
	sec := a.handler(t, "security-admin", addForm)
	for _, target := range []string{"/mirrors/new", "/mirrors/npm-main/edit"} {
		expect(t, "security admin "+target, do(sec, http.MethodGet, target, nil), http.StatusForbidden,
			"only an admin adds or changes a mirror")
	}
	expect(t, "security admin post", do(sec, http.MethodPost, "/mirrors", url.Values{}), http.StatusForbidden)
}

func TestMirrorCreate(t *testing.T) {
	a := &addFakes{}
	h := a.handler(t, "admin", addForm)
	form := url.Values{"type": {"npm"}, "name": {"npm-main"}, "upstream": {" https://npm.example.org/ "},
		"private_host": {"npm.example.org"}, "private_host_reason": {"lab"}, "private_host_owner": {"bob"},
		"plain_http_reason": {"left out"}, "pull_without_token": {"1"}, "pull_reason": {"docs"},
		"pull_owner": {"bob"}, "cooldown": {"1"}, "cooldown_unit": {"d"}, "dry_run": {"never"},
		"dry_run_reason": {"trial"}, "dry_run_owner": {"bob"}, "install_scripts": {"block"},
		"reason": {"short cooldown"}, "ca_pem": {"-----BEGIN CERTIFICATE-----\r\nx\r\n"}}
	w := do(h, http.MethodPost, "/mirrors", form)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/mirrors/npm-main" {
		t.Fatalf("create: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
	want := admin.MirrorKeys{"type": "npm", "upstream": "https://npm.example.org/",
		"upstream_private_host": "npm.example.org", "upstream_private_host_reason": "lab",
		"upstream_private_host_owner": "bob", "upstream_ca_pem": "-----BEGIN CERTIFICATE-----\nx\n",
		"pull_without_token": true, "pull_without_token_reason": "docs", "pull_without_token_owner": "bob",
		"policy.cooldown": "1d", "policy.dry_run": true, "policy.dry_run_until": "never",
		"policy.dry_run_until_reason": "trial", "policy.dry_run_until_owner": "bob",
		"policy.install_scripts": "block", "policy.reason": "short cooldown"}
	if a.created.Name != "npm-main" || !reflect.DeepEqual(a.created.Keys, want) {
		t.Errorf("request = %+v", a.created)
	}
	for dry, keys := range map[string]admin.MirrorKeys{
		"off":   {"policy.dry_run": false},
		"until": {"policy.dry_run": true, "policy.dry_run_until": "2026-12-31T00:00:00Z"},
		"":      {},
	} {
		do(h, http.MethodPost, "/mirrors", url.Values{"type": {"go"}, "name": {"go-main"}, "upstream": {"u"},
			"dry_run": {dry}, "dry_run_until": {"2026-12-31 00:00"}, "install_scripts": {"block"}})
		keys["type"], keys["upstream"] = "go", "u"
		if !reflect.DeepEqual(a.created.Keys, keys) {
			t.Errorf("dry run %q: %v", dry, a.created.Keys)
		}
	}
}

func TestMirrorCreateRefused(t *testing.T) {
	a := &addFakes{}
	h := a.handler(t, "admin", addForm)
	expect(t, "a bad end", do(h, http.MethodPost, "/mirrors", url.Values{"type": {"go"}, "dry_run": {"until"},
		"dry_run_until": {"soon"}}), http.StatusBadRequest, "not saved: <bdi>dry run until: a date")
	a.err = &admin.Problem{Code: admin.ProblemInvalidRequest, Detail: "upstream: <b>http</b> only",
		Errors: []admin.FieldError{{Pointer: "/upstream", Message: "http only for a <private> host"}}}
	w := do(h, http.MethodPost, "/mirrors", url.Values{"type": {"go"}, "name": {"go-main"}, "upstream": {"http://x/"}})
	expect(t, "a field", w, http.StatusBadRequest, "! <bdi>http only for a &lt;private&gt; host</bdi>",
		`value="http://x/"`)
	if strings.Contains(w.Body.String(), "not saved") {
		t.Error("a message of a field also shows in the line of the form")
	}
	a.err = &admin.Problem{Code: admin.ProblemAlreadyExists, Detail: "a mirror of this name exists already"}
	expect(t, "taken", do(h, http.MethodPost, "/mirrors", url.Values{"type": {"go"}, "name": {"go-main"}}),
		http.StatusConflict, "not saved: <bdi>a mirror of this name exists already</bdi>")
	a.err = errors.New("disk")
	expect(t, "internal", do(h, http.MethodPost, "/mirrors", url.Values{"type": {"go"}}),
		http.StatusInternalServerError, "not saved:")
	expect(t, "a large form", do(h, http.MethodPost, "/mirrors", url.Values{"ca_pem": {string(make([]byte, 70000))}}),
		http.StatusBadRequest)
	noCaller := pagesHandler(t, "admin", &fakeAccount{noCaller: true}, &fakeOps{})
	expect(t, "no caller", do(noCaller, http.MethodPost, "/mirrors", url.Values{"type": {"go"}}),
		http.StatusUnauthorized)
}

func TestMirrorEdit(t *testing.T) {
	a := &addFakes{conf: admin.MirrorConfig{Name: "npm-main", Type: "npm", Upstream: "https://npm.example.org/",
		UpstreamPrivateHost: "npm.example.org", UpstreamPrivateHostReason: "lab", UpstreamPrivateHostOwner: "bob",
		PullWithoutToken: true, PullWithoutTokenReason: "docs", PullWithoutTokenOwner: "bob", ETag: `"e1"`}}
	h := a.handler(t, "admin", addForm)
	expect(t, "the form", do(h, http.MethodGet, "/mirrors/npm-main/edit", nil), http.StatusOK,
		`name="etag" value="&#34;e1&#34;"`, `value="https://npm.example.org/"`, `name="pull_without_token" value="1" checked`)
	w := do(h, http.MethodPost, "/mirrors/npm-main/edit", url.Values{"etag": {`"e1"`},
		"upstream": {"https://npm2.example.org/"}, "private_host": {"npm.example.org"},
		"private_host_reason": {"lab"}, "private_host_owner": {"bob"}, "plain_http": {"1"},
		"plain_http_reason": {"old box"}, "plain_http_owner": {"bob"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/mirrors/npm-main" {
		t.Fatalf("edit: %d\n%s", w.Code, w.Body)
	}
	want := admin.MirrorPatch{Set: admin.MirrorKeys{"upstream": "https://npm2.example.org/",
		"upstream_plain_http": true, "upstream_plain_http_reason": "old box", "upstream_plain_http_owner": "bob"},
		Null: []string{"pull_without_token", "pull_without_token_owner", "pull_without_token_reason"}}
	if !reflect.DeepEqual(a.patch, want) || !reflect.DeepEqual(a.ifMatch, []string{`"e1"`}) {
		t.Errorf("patch = %+v, If-Match %v", a.patch, a.ifMatch)
	}
	a.err = &admin.Problem{Code: admin.ProblemPreconditionFailed, Detail: "the mirror changed; reload it"}
	expect(t, "a stale ETag", do(h, http.MethodPost, "/mirrors/npm-main/edit", url.Values{"etag": {`"old"`}}),
		http.StatusPreconditionFailed, "not saved: <bdi>the mirror changed; reload it</bdi>",
		`name="etag" value="&#34;old&#34;"`)
	a.conf.FromFile = []string{"type", "upstream"}
	expect(t, "a mirror of the file", do(h, http.MethodGet, "/mirrors/npm-main/edit", nil), http.StatusOK,
		"the mirror is defined in the config file", `type="submit" disabled`)
	failing := pagesHandler(t, "admin", &fakeAccount{}, &fakeOps{mirrors: fakeMirrors{
		config: func(string) (admin.MirrorConfig, error) {
			return admin.MirrorConfig{}, admin.NewProblem(admin.ProblemNotFound, "no mirror has this name")
		}}})
	expect(t, "a large form", do(h, http.MethodPost, "/mirrors/npm-main/edit",
		url.Values{"ca_pem": {strings.Repeat("x", 70000)}}), http.StatusBadRequest)
	noCaller := pagesHandler(t, "admin", &fakeAccount{noCaller: true}, &fakeOps{})
	expect(t, "no caller", do(noCaller, http.MethodGet, "/mirrors/npm-main/edit", nil), http.StatusUnauthorized)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		expect(t, "no mirror "+method, do(failing, method, "/mirrors/gone/edit", url.Values{}), http.StatusNotFound,
			"cannot read: <bdi>no mirror has this name</bdi>")
	}
}
