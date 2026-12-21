// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// entriesTest is an API whose config file has a deny entry on PyPI and an allow entry on the mirror npm-main.
type entriesTest struct {
	*apiTest
	block, allow, read APICaller
	settings           *config.Settings
	tokens             int
}

func newEntriesTest(t *testing.T) *entriesTest {
	t.Helper()
	s := config.Defaults()
	s.Mirrors["npm-main"] = &config.Mirror{Type: "npm", Upstream: "https://registry.npmjs.org"}
	s.Mirrors["npm-main"].Policy.Allow = []config.Rule{{Package: "left-pad", Version: "1.3.0", Reason: "file allow"}}
	s.Mirrors["oci-main"] = &config.Mirror{Type: "oci", Upstream: "https://registry-1.docker.io"}
	s.Types["pypi"] = &config.TypeSettings{Policy: config.Policy{Deny: []config.Rule{{Package: "Evil_Pkg",
		Version: "v1.0", Reason: "file deny"}}}}
	s.Types["npm"] = nil
	x := &entriesTest{apiTest: newAPITest(t, true, func(o *APIOptions) { o.Settings = s }), settings: s}
	x.block = x.caller(t, auth.PackagesBlock)
	x.allow = x.caller(t, auth.PolicyWrite)
	x.read = x.caller(t, auth.SettingsRead)
	return x
}

func (x *entriesTest) caller(t *testing.T, scopes ...auth.Scope) APICaller {
	t.Helper()
	x.tokens++
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "t" + strconv.Itoa(x.tokens),
		Port: auth.AdminPort, Scopes: scopes})
	who, err := x.api.Authenticate(addrCtx("192.0.2.1"), bearer(AdminAPIPort, tok))
	if err != nil {
		t.Fatal(err)
	}
	return who
}

func entryBody(req EntryRequest) func(*EntryRequest) error {
	return func(dst *EntryRequest) error {
		*dst = req
		return nil
	}
}

func (x *entriesTest) create(list EntryList, req EntryRequest) (EntryView, error) {
	who := x.block
	if list == AllowList {
		who = x.allow
	}
	return x.api.CreateEntry(addrCtx("192.0.2.1"), who, list, entryBody(req))
}

func (x *entriesTest) lastKind(t *testing.T) store.AuditEntry {
	t.Helper()
	rows, err := x.st.AuditEntries(context.Background(), store.AuditFilter{}, store.AuditPage{Limit: 1})
	if err != nil || len(rows) != 1 {
		t.Fatalf("the audit log: %v", err)
	}
	return rows[0]
}

// entryText sums up an entry without its time and ETag, which TestEntryETag checks.
func entryText(v EntryView) string {
	return fmt.Sprintf("%s %s/%s %s@%s %q %s %v", v.ID, v.Type, v.Mirror, v.Package, v.Version, v.Reason, v.Source,
		strings.HasPrefix(v.CreatedBy, "token:"))
}

// auditText sums up an audit log entry of a change of an entry.
func auditText(e store.AuditEntry) string {
	return fmt.Sprintf("%s %s %s@%s %q %s %s %s", e.Kind, e.Mirror, e.Package, e.Version, e.Reason, e.Port, e.Address,
		e.Details)
}

func TestCreateEntry(t *testing.T) {
	t.Parallel()
	x := newEntriesTest(t)
	deny, err := x.create(DenyList, EntryRequest{Type: "pypi", Package: "Requests", Version: "v2.0", Reason: "incident"})
	if got := entryText(deny); err != nil || got != `1 pypi/ requests@v2.0 "incident" database true` {
		t.Fatalf("%s, %v", got, err)
	}
	if got := auditText(x.lastKind(t)); got != `policy.deny  requests@v2.0 "incident" admin 192.0.2.1 `+
		`{"notes":[{"name":"entry","value":"1"},{"name":"type","value":"pypi"}]}` {
		t.Errorf("audit: %s", got)
	}
	allow, err := x.create(AllowList, EntryRequest{Mirror: "npm-main", Package: "next", Version: "16.5.2",
		Reason: "urgent fix"})
	if got := entryText(allow); err != nil || got != `1 /npm-main next@16.5.2 "urgent fix" database true` {
		t.Fatalf("%s, %v", got, err)
	}
	if got := auditText(x.lastKind(t)); !strings.HasPrefix(got, "policy.allow npm-main next@16.5.2") {
		t.Errorf("audit: %s", got)
	}
	_, err = x.create(DenyList, EntryRequest{Type: "pypi", Package: "requests", Version: "2", Reason: "again"})
	var p *Problem
	if !errors.As(err, &p) || p.Code+" "+p.Existing != "already-exists /api/v1/deny-entries/1" {
		t.Errorf("the same entry again: %v", err)
	}
	// The allow list is apart from the deny list.
	if _, err := x.create(AllowList, EntryRequest{Type: "pypi", Package: "requests", Version: "2.0",
		Reason: "r"}); err != nil {
		t.Errorf("an allow entry with the key of a deny entry: %v", err)
	}
}

func TestCreateEntryRefuses(t *testing.T) {
	t.Parallel()
	x := newEntriesTest(t)
	long := strings.Repeat("p", 1025)
	for _, c := range []struct {
		name string
		list EntryList
		req  EntryRequest
		code string
		ptr  string
	}{
		{"neither type nor mirror", DenyList, EntryRequest{Package: "a", Reason: "r"}, ProblemInvalidRequest, "/type"},
		{"both", DenyList, EntryRequest{Type: "npm", Mirror: "npm-main", Package: "a", Reason: "r"},
			ProblemInvalidRequest, "/type"},
		{"type without an adapter", DenyList, EntryRequest{Type: "oci", Package: "a", Reason: "r"},
			ProblemInvalidRequest, "/type"},
		{"mirror without an adapter", DenyList, EntryRequest{Mirror: "oci-main", Package: "a", Reason: "r"},
			ProblemInvalidRequest, "/type"},
		{"unknown mirror", DenyList, EntryRequest{Mirror: "nope", Package: "a", Reason: "r"}, ProblemInvalidRequest,
			"/mirror"},
		{"no reason", DenyList, EntryRequest{Type: "npm", Package: "a"}, ProblemInvalidRequest, "/reason"},
		{"token in the reason", DenyList, EntryRequest{Type: "npm", Package: "a", Reason: "mirror_api_x"},
			ProblemInvalidRequest, "/reason"},
		{"long name", DenyList, EntryRequest{Type: "npm", Package: long, Reason: "r"}, ProblemInvalidRequest,
			"/package"},
		{"prefix in an allow entry", AllowList, EntryRequest{Type: "npm", Package: "a*", Reason: "r"},
			ProblemInvalidRequest, "/package"},
		{"prefix with a version", DenyList, EntryRequest{Type: "npm", Package: "a*", Version: "1.0.0", Reason: "r"},
			ProblemInvalidRequest, "/version"},
		{"version npm cannot read", DenyList, EntryRequest{Type: "npm", Package: "a", Version: "one", Reason: "r"},
			ProblemInvalidRequest, "/version"},
		{"name the type refuses", DenyList, EntryRequest{Type: "cargo", Package: "9lives", Reason: "r"},
			ProblemInvalidRequest, "/package"},
		{"entry of the file", DenyList, EntryRequest{Type: "pypi", Package: "evil-pkg", Version: "1.0.0",
			Reason: "r"}, ProblemSetInFile, ""},
		{"allow entry of the file", AllowList, EntryRequest{Mirror: "npm-main", Package: "left-pad",
			Version: "1.3.0", Reason: "r"}, ProblemSetInFile, ""},
	} {
		_, err := x.create(c.list, c.req)
		var p *Problem
		if !errors.As(err, &p) || p.Code != c.code || (c.ptr != "" && p.Errors[0].Pointer != c.ptr) ||
			strings.Contains(p.Detail, "mirror_api_x") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if x.lastKind(t).Kind != "token.create" {
		t.Error("a refused entry wrote to the audit log")
	}
}

func TestCreateEntryChecksTheScopeFirst(t *testing.T) {
	t.Parallel()
	x := newEntriesTest(t)
	called := false
	body := func(*EntryRequest) error {
		called = true
		return errors.New("body")
	}
	ctx := addrCtx("192.0.2.1")
	for _, c := range []struct {
		who  APICaller
		list EntryList
	}{{x.allow, DenyList}, {x.block, AllowList}, {x.read, DenyList}} {
		if _, err := x.api.CreateEntry(ctx, c.who, c.list, body); codeOf(err) != ProblemForbidden || called {
			t.Errorf("list %d: %v, body read %v", c.list, err, called)
		}
	}
	if _, err := x.api.CreateEntry(ctx, x.block, DenyList, body); err == nil || err.Error() != "body" {
		t.Errorf("a body that fails: %v", err)
	}
	if err := x.api.DeleteEntry(ctx, x.allow, DenyList, "1", nil); codeOf(err) != ProblemForbidden {
		t.Errorf("delete without the scope: %v", err)
	}
	if _, err := x.api.GetEntry(ctx, x.allow, DenyList, "1"); codeOf(err) != ProblemForbidden {
		t.Errorf("get without the scope: %v", err)
	}
	if _, err := x.api.ListEntries(ctx, x.block, AllowList, query(t, "", EntryListParams)); codeOf(err) !=
		ProblemForbidden {
		t.Errorf("list without the scope: %v", err)
	}
}

func TestDeleteEntry(t *testing.T) {
	t.Parallel()
	x := newEntriesTest(t)
	ctx := addrCtx("192.0.2.1")
	e, err := x.create(DenyList, EntryRequest{Mirror: "npm-main", Package: "axios", Version: "1.14.1", Reason: "r"})
	if err != nil {
		t.Fatal(err)
	}
	file, err := x.api.ListEntries(ctx, x.read, DenyList, query(t, "source=file", EntryListParams))
	if err != nil || len(file.Items) != 1 {
		t.Fatalf("%+v, %v", file, err)
	}
	for _, c := range []struct {
		name, id string
		ifMatch  []string
		code     string
	}{
		{"no If-Match", e.ID, nil, ProblemPreconditionRequired},
		{"star", e.ID, []string{"*"}, ProblemInvalidRequest},
		{"two values", e.ID, []string{e.ETag, e.ETag}, ProblemInvalidRequest},
		{"stale", e.ID, []string{`"stale"`}, ProblemPreconditionFailed},
		{"bad id", "a/b", []string{e.ETag}, ProblemInvalidRequest},
		{"unknown id", "99", []string{e.ETag}, ProblemNotFound},
		{"id that is no number", "x9", []string{e.ETag}, ProblemNotFound},
		{"entry of the file", file.Items[0].ID, []string{file.Items[0].ETag}, ProblemSetInFile},
		{"unknown entry of the file", "f00", []string{e.ETag}, ProblemNotFound},
	} {
		if err := x.api.DeleteEntry(ctx, x.block, DenyList, c.id, c.ifMatch); codeOf(err) != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if k := x.lastKind(t).Kind; k != "policy.deny" {
		t.Errorf("a refused removal wrote %s", k)
	}
	if err := x.api.DeleteEntry(ctx, x.block, DenyList, e.ID, []string{e.ETag}); err != nil {
		t.Fatal(err)
	}
	if a := x.lastKind(t); a.Kind != "policy.deny-remove" || a.Mirror != "npm-main" || a.Package != "axios" {
		t.Errorf("audit: %+v", a)
	}
	if err := x.api.DeleteEntry(ctx, x.block, DenyList, e.ID, []string{e.ETag}); codeOf(err) != ProblemNotFound {
		t.Errorf("a second removal: %v", err)
	}
}

func TestEntriesIgnored(t *testing.T) {
	t.Parallel()
	x := newEntriesTest(t)
	e, err := x.create(AllowList, EntryRequest{Type: "npm", Package: "next", Reason: "r"})
	if err != nil {
		t.Fatal(err)
	}
	x.settings.Database.IgnoreSettings = true
	if _, err := x.create(AllowList, EntryRequest{Type: "npm", Package: "a", Reason: "r"}); codeOf(err) !=
		ProblemSettingsIgnored {
		t.Errorf("create: %v", err)
	}
	if err := x.api.DeleteEntry(addrCtx("192.0.2.1"), x.allow, AllowList, e.ID, []string{e.ETag}); codeOf(err) !=
		ProblemSettingsIgnored {
		t.Errorf("delete: %v", err)
	}
	// The list still shows the entry, marked as not in force, and the entries of the file as in force.
	p, err := x.api.ListEntries(addrCtx("192.0.2.1"), x.read, AllowList, query(t, "", EntryListParams))
	if err != nil || len(p.Items) != 2 || !p.Items[0].InForce || p.Items[1].InForce {
		t.Errorf("list with ignore_settings: %+v, %v", p.Items, err)
	}
}

// TestEntryCap: a list takes no more entries on one scope than the cap; another scope still takes one.
func TestEntryCap(t *testing.T) {
	t.Parallel()
	x := newEntriesTest(t)
	x.api.maxEntries = 1
	for _, c := range []struct {
		req  EntryRequest
		code string
	}{{EntryRequest{Type: "npm", Package: "a", Reason: "r"}, ""},
		{EntryRequest{Type: "npm", Package: "b", Reason: "r"}, ProblemTooManyEntries},
		{EntryRequest{Mirror: "npm-main", Package: "b", Reason: "r"}, ""}} {
		if _, err := x.create(DenyList, c.req); codeOf(err) != c.code || c.code == "" && err != nil {
			t.Errorf("%+v: %v, want %q", c.req, err, c.code)
		}
	}
}

func TestListAndGetEntries(t *testing.T) {
	t.Parallel()
	x := newEntriesTest(t)
	ctx := addrCtx("192.0.2.1")
	for _, req := range []EntryRequest{{Type: "npm", Package: "b-pkg", Reason: "r"},
		{Mirror: "npm-main", Package: "a-pkg", Version: "1.0.0", Reason: "r"}, {Type: "npm", Package: "c-*", Reason: "r"}} {
		x.clock = x.clock.Add(1e9)
		if _, err := x.create(DenyList, req); err != nil {
			t.Fatal(err)
		}
	}
	names := func(raw string) string {
		p, err := x.api.ListEntries(ctx, x.read, DenyList, query(t, raw, EntryListParams))
		if err != nil {
			return err.Error()
		}
		var out []string
		for _, e := range p.Items {
			out = append(out, e.Package)
		}
		return strings.Join(out, ",") + "|" + p.Next
	}
	for raw, want := range map[string]string{
		"":                 "a-pkg,b-pkg,c-*,evil-pkg|",
		"type=npm":         "b-pkg,c-*|",
		"mirror=npm-main":  "a-pkg|",
		"source=file":      "evil-pkg|",
		"prefix=c":         "c-*|",
		"sort=-created_at": "c-*,a-pkg,b-pkg,evil-pkg|",
		"type=go":          "|",
	} {
		if got := names(raw); got != want {
			t.Errorf("%q: %s, want %s", raw, got, want)
		}
	}
	first, err := x.api.ListEntries(ctx, x.read, DenyList, query(t, "limit=3", EntryListParams))
	if err != nil || len(first.Items) != 3 || first.Next == "" {
		t.Fatalf("%+v, %v", first, err)
	}
	if got := names("limit=3&cursor=" + first.Next); got != "evil-pkg|" {
		t.Errorf("the second page: %s", got)
	}
	for _, e := range first.Items {
		got, err := x.api.GetEntry(ctx, x.block, DenyList, e.ID)
		if err != nil || got != e {
			t.Errorf("get %s: %+v, %v", e.ID, got, err)
		}
	}
}

func TestListAndGetEntriesRefuse(t *testing.T) {
	t.Parallel()
	x := newEntriesTest(t)
	ctx := addrCtx("192.0.2.1")
	file, err := x.api.GetEntry(ctx, x.read, DenyList, "f"+strings.Repeat("0", 32))
	if codeOf(err) != ProblemNotFound {
		t.Errorf("an unknown entry of the file: %+v, %v", file, err)
	}
	if p, err := x.api.ListEntries(ctx, x.read, AllowList, query(t, "", EntryListParams)); err != nil ||
		len(p.Items) != 1 {
		t.Errorf("the allow entries: %+v, %v", p, err)
	}
	for _, raw := range []string{"type=gem", "mirror=A", "source=x", "sort=name", "limit=0", "type=npm&mirror=m"} {
		if _, err := x.api.ListEntries(ctx, x.read, DenyList, query(t, raw, EntryListParams)); codeOf(err) !=
			ProblemInvalidRequest {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

// requestTest is a mirror of PyPI with the versions demo 1.0, old enough, and demo 2.0, in its cooldown, and an
// API on the same database whose caller may change both lists.
type requestTest struct {
	*env
	api *API
	who APICaller
}

func newRequestTest(t *testing.T) *requestTest {
	t.Helper()
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "demo.tar.gz", content: "a"}}},
		ver{v: "2.0", published: testNow.Add(-days(1)), files: []upFile{{name: "demo2.tar.gz", content: "b"}}})
	m, _ := accounts(t, e.st)
	if _, err := m.CreateUser(context.Background(), operator("root"), auth.NewUser{Name: "alice", Role: auth.Admin,
		Password: "correct horse battery staple"}); err != nil {
		t.Fatal(err)
	}
	api, err := NewAPI(APIOptions{Store: e.st, Accounts: m, Audit: e.core.log, Settings: e.settings,
		NodeID: "node-1", Now: func() time.Time { return testNow }, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	who, err := api.Authenticate(addrCtx("192.0.2.1"), bearer(AdminAPIPort, issue(t, m, auth.TokenRequest{
		Kind: auth.APIToken, Name: "admin", Port: auth.AdminPort, Scopes: []auth.Scope{auth.PackagesBlock,
			auth.PolicyWrite}})))
	if err != nil {
		t.Fatal(err)
	}
	return &requestTest{env: e, api: api, who: who}
}

// file gets the version of demo and checks the answer.
func (x *requestTest) file(v, code string, status int) {
	x.t.Helper()
	name := map[string]string{"1.0": "demo.tar.gz", "2.0": "demo2.tar.gz"}[v]
	got, body := x.get("file/demo@"+v+"/"+name, goodToken)
	wantStatus(x.t, got, body, status, code)
}

func (x *requestTest) add(list EntryList, req EntryRequest) EntryView {
	x.t.Helper()
	v, err := x.api.CreateEntry(addrCtx("192.0.2.1"), x.who, list, entryBody(req))
	if err != nil {
		x.t.Fatal(err)
	}
	return v
}

func (x *requestTest) remove(list EntryList, id string) {
	x.t.Helper()
	v, err := x.api.GetEntry(addrCtx("192.0.2.1"), x.who, list, id)
	if err == nil {
		err = x.api.DeleteEntry(addrCtx("192.0.2.1"), x.who, list, v.ID, []string{v.ETag})
	}
	if err != nil {
		x.t.Fatalf("remove entry %s: %v", id, err)
	}
}

// TestEntryBlocksFromTheNextRequest: a deny entry of the admin API blocks a version from the next request, also
// when its file is in the cache; removing it serves the cached file again. An allow entry lets a version in its
// cooldown through. With database.ignore_settings the core reads no entry.
func TestEntryBlocksFromTheNextRequest(t *testing.T) {
	t.Parallel()
	x := newRequestTest(t)
	x.file("1.0", "", http.StatusOK)
	fetched := x.up.count("/files/demo/demo.tar.gz")
	deny := x.add(DenyList, EntryRequest{Mirror: "main", Package: "Demo", Version: "1.0.0", Reason: "incident"})
	x.file("1.0", "deny-list", http.StatusForbidden)
	x.remove(DenyList, deny.ID)
	x.file("1.0", "", http.StatusOK)
	if got := x.up.count("/files/demo/demo.tar.gz"); got != fetched || fetched != 1 {
		t.Errorf("the file was fetched %d times, %d before the entry", got, fetched)
	}
	x.file("2.0", "cooldown-active", http.StatusForbidden)
	x.add(AllowList, EntryRequest{Type: "pypi", Package: "demo", Version: "2.0", Reason: "urgent fix"})
	x.file("2.0", "", http.StatusOK)
	x.core.state.Load().mirrors["main"].fileOnly = true
	x.add(DenyList, EntryRequest{Type: "pypi", Package: "demo", Reason: "every version"})
	x.file("1.0", "", http.StatusOK)
	x.core.state.Load().mirrors["main"].fileOnly = false
	x.file("1.0", "deny-list", http.StatusForbidden)
}

// TestBadEntryBlocksTheMirror: an entry that the rules refuse, or that was added on the mirror for another package
// type, blocks every version of the mirror with policy-unavailable; the log names it once per change, and it can
// still be removed. A start with an entry of another type is refused.
func TestBadEntryBlocksTheMirror(t *testing.T) {
	t.Parallel()
	x := newRequestTest(t)
	logs := &logBuffer{}
	x.core.logger = slog.New(slog.NewTextHandler(logs, nil))
	bad := addRow(t, x.st, store.AllowEntries, store.PolicyEntry{Level: store.LevelType, Scope: "pypi", Type: "pypi",
		Package: "other", Version: "1.*", Reason: "r", CreatedBy: "system", CreatedAt: testNow})
	x.file("1.0", codePolicyUnavailable, http.StatusForbidden)
	x.file("1.0", codePolicyUnavailable, http.StatusForbidden)
	want := "allow entry " + strconv.FormatInt(bad.ID, 10) + " does not fit the rules of its package type"
	if got := logs.String(); strings.Count(got, want) != 1 {
		t.Errorf("the log names the entry once per change:\n%s", got)
	}
	x.remove(AllowList, strconv.FormatInt(bad.ID, 10))
	x.file("1.0", "", http.StatusOK)
	wrong := addRow(t, x.st, store.DenyEntries, store.PolicyEntry{Level: store.LevelMirror, Scope: "main",
		Type: "npm", Package: "x", Reason: "r", CreatedBy: "system", CreatedAt: testNow})
	x.file("1.0", codePolicyUnavailable, http.StatusForbidden)
	if !strings.Contains(logs.String(), "deny entry "+strconv.FormatInt(wrong.ID, 10)+" was added for another") {
		t.Errorf("log: %s", logs.String())
	}
	_, err := New(Options{Settings: x.settings, Store: x.st, Blobs: x.blobs, Audit: x.core.log, Auth: x.auth,
		Upstreams: map[string]Doer{"main": x.up.anyHost()}})
	if err == nil || !strings.Contains(err.Error(), "deny entry "+strconv.FormatInt(wrong.ID, 10)+" on mirror main "+
		"(type npm, the mirror is pypi)") {
		t.Errorf("a start with an entry of another type: %v", err)
	}
	x.settings.Mirrors["main"].Type = "npm"
	if err := CheckEntryTypes(context.Background(), x.st, x.settings); err != nil {
		t.Errorf("the type the entry was added for: %v", err)
	}
	x.settings.Database.IgnoreSettings = true
	x.settings.Mirrors["main"].Type = "go"
	if err := CheckEntryTypes(context.Background(), x.st, x.settings); err != nil {
		t.Errorf("with ignore_settings: %v", err)
	}
}

// addRow adds an entry to the database as another node or an older build could have, without the checks of the
// API.
func addRow(t *testing.T, st *store.Store, list store.EntryList, e store.PolicyEntry) store.PolicyEntry {
	t.Helper()
	err := st.WriteAgreed(context.Background(), func(a *store.Agreed) error {
		var err error
		e, err = a.AddPolicyEntry(context.Background(), list, e)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}
