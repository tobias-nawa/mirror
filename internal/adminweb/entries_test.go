// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// entriesOps answers the entry operations from its fields and records the changes it got.
type entriesOps struct {
	Ops
	deny, allow []admin.EntryView
	listErr     error
	entry       admin.EntryView
	getErr      error
	createErr   error
	created     admin.EntryRequest
	createdList admin.EntryList
	deleteErr   error
	deleted     []string
	// view and config answer GetMirror and MirrorConfig of the head of mirror-detail.
	view   admin.MirrorView
	config admin.MirrorConfig
}

func (o *entriesOps) GetMirror(context.Context, admin.Caller, string) (admin.MirrorView, error) {
	return o.view, nil
}

func (o *entriesOps) MirrorConfig(context.Context, admin.Caller, string) (admin.MirrorConfig, error) {
	return o.config, nil
}

// entriesAccount is auditAccount with the settings of the mirror pages.
type entriesAccount struct {
	auditAccount
}

func (entriesAccount) MirrorForm() user.MirrorForm { return user.MirrorForm{RepositoryPort: 6477} }

// ListEntries answers the entries of the level of the query: the package type or the mirror.
func (o *entriesOps) ListEntries(_ context.Context, _ admin.Caller, list admin.EntryList, q admin.Query) (
	admin.EntryPage, error) {
	all := o.deny
	if list == admin.AllowList {
		all = o.allow
	}
	typ, _ := q.Text("type", 64, nil)
	var out []admin.EntryView
	for _, e := range all {
		if (e.Type != "") == (typ != "") {
			out = append(out, e)
		}
	}
	return admin.EntryPage{Items: out}, o.listErr
}

func (o *entriesOps) GetEntry(context.Context, admin.Caller, admin.EntryList, string) (admin.EntryView, error) {
	return o.entry, o.getErr
}

func (o *entriesOps) CreateEntry(_ context.Context, _ admin.Caller, list admin.EntryList,
	body func(*admin.EntryRequest) error) (admin.EntryView, error) {
	o.createdList = list
	if err := body(&o.created); err != nil {
		return admin.EntryView{}, err
	}
	return admin.EntryView{}, o.createErr
}

func (o *entriesOps) DeleteEntry(_ context.Context, _ admin.Caller, _ admin.EntryList, id string,
	ifMatch []string) error {
	o.deleted = append(o.deleted, id+" "+strings.Join(ifMatch, ","))
	return o.deleteErr
}

func TestEntriesOfMirror(t *testing.T) {
	ops := &entriesOps{deny: []admin.EntryView{
		{ID: "f1", Mirror: "npm-main", Package: "event-stream", Version: "3.3.6", Reason: "GHSA", Source: "file"},
		{ID: "12", Mirror: "npm-main", Package: "<b>axios</b>", Version: "1.14.1", Reason: "malicious",
			Source: "database"},
		{ID: "14", Type: "npm", Package: "left-pad", Reason: "type level", Source: "database"},
	}, allow: []admin.EntryView{{ID: "13", Mirror: "npm-main", Package: "typescript", Source: "database"}}}
	h := auditHandler(t, entriesAccount{}, ops)
	w := auditSend(h, http.MethodGet, "/mirrors/npm-main", nil)
	auditExpect(t, "the entries", w, http.StatusOK, "Mirrors &gt; npm-main", "Deny entries <bdi>3</bdi>",
		"Allow entries <bdi>1</bdi>", "config file", "&lt;b&gt;axios&lt;/b&gt;", `href="/mirrors/npm-main/deny/12/remove"`,
		`href="/mirrors/npm-main/allow/new"`, ">every<")
	if strings.Contains(w.Body.String(), "/deny/f1/remove") || strings.Contains(w.Body.String(), "/deny/14/remove") {
		t.Error("an entry of the config file or of the package type has Remove")
	}
	if !strings.Contains(w.Body.String(), "<td>npm</td>") {
		t.Errorf("the entry of the package type does not name its level:\n%s", w.Body)
	}
	auditExpect(t, "no such mirror", auditSend(h, http.MethodGet, "/mirrors/gone", nil), http.StatusNotFound,
		"no such mirror")
	auditExpect(t, "no such list", auditSend(h, http.MethodGet, "/mirrors/npm-main/pin/new", nil),
		http.StatusNotFound, "no such entry")
	ops.listErr = errors.New("database")
	auditExpect(t, "a list that cannot be read", auditSend(h, http.MethodGet, "/mirrors/npm-main", nil),
		http.StatusInternalServerError, "cannot read")
	gone := auditHandler(t, entriesAccount{auditAccount{noCaller: true}}, ops)
	auditExpect(t, "no session", auditSend(gone, http.MethodGet, "/mirrors/npm-main", nil),
		http.StatusUnauthorized, "cannot read")
}

func TestEntriesAdd(t *testing.T) {
	ops := &entriesOps{}
	h := auditHandler(t, entriesAccount{}, ops)
	auditExpect(t, "the form", auditSend(h, http.MethodGet, "/mirrors/npm-main/deny/new", nil), http.StatusOK,
		"Add deny entry", `action="/mirrors/npm-main/deny"`)
	auditExpect(t, "the allow form", auditSend(h, http.MethodGet, "/mirrors/npm-main/allow/new", nil),
		http.StatusOK, "Add allow entry")
	auditExpect(t, "no such mirror", auditSend(h, http.MethodGet, "/mirrors/gone/deny/new", nil),
		http.StatusNotFound)
	form := url.Values{"package": {" axios "}, "version": {"1.14.1"}, "reason": {"malicious"}}
	auditExpect(t, "an entry", auditSend(h, http.MethodPost, "/mirrors/npm-main/deny", form), http.StatusSeeOther,
		"/mirrors/npm-main")
	if want := (admin.EntryRequest{Mirror: "npm-main", Package: "axios", Version: "1.14.1",
		Reason: "malicious"}); ops.created != want || ops.createdList != admin.DenyList {
		t.Errorf("the entry: %v %+v", ops.createdList, ops.created)
	}
	ops.createErr = admin.NewProblem(admin.ProblemInvalidRequest, "version: <one exact version>")
	auditExpect(t, "a refused entry", auditSend(h, http.MethodPost, "/mirrors/npm-main/allow", form),
		http.StatusBadRequest, "not added: <bdi>version: &lt;one exact version&gt;</bdi>", `value="axios"`)
	auditExpect(t, "a post to no mirror", auditSend(h, http.MethodPost, "/mirrors/gone/deny", form),
		http.StatusNotFound)
	gone := auditHandler(t, entriesAccount{auditAccount{noCaller: true}}, ops)
	auditExpect(t, "no session", auditSend(gone, http.MethodPost, "/mirrors/npm-main/deny", form),
		http.StatusUnauthorized, "not added")
}

func TestEntriesRemove(t *testing.T) {
	ops := &entriesOps{entry: admin.EntryView{ID: "12", Mirror: "npm-main", Package: "axios", Reason: "malicious",
		Source: "database", ETag: `"e1"`}}
	h := auditHandler(t, entriesAccount{}, ops)
	auditExpect(t, "the confirmation", auditSend(h, http.MethodGet, "/mirrors/npm-main/deny/12/remove", nil),
		http.StatusOK, "decides nothing from the next request", `value="&#34;e1&#34;"`, ">every<")
	auditExpect(t, "a removal", auditSend(h, http.MethodPost, "/mirrors/npm-main/deny/12/remove",
		url.Values{"etag": {`"e1"`}}), http.StatusSeeOther, "/mirrors/npm-main")
	if len(ops.deleted) != 1 || ops.deleted[0] != `12 "e1"` {
		t.Errorf("the removal: %q", ops.deleted)
	}
	ops.deleteErr = admin.NewProblem(admin.ProblemPreconditionFailed, "the entry changed")
	auditExpect(t, "a stale ETag", auditSend(h, http.MethodPost, "/mirrors/npm-main/deny/12/remove",
		url.Values{"etag": {`"old"`}}), http.StatusPreconditionFailed, "not removed: <bdi>the entry changed</bdi>")
	auditExpect(t, "no such list", auditSend(h, http.MethodPost, "/mirrors/npm-main/pin/12/remove", url.Values{}),
		http.StatusNotFound)

	for name, e := range map[string]admin.EntryView{
		"an entry of another mirror": {ID: "12", Mirror: "pypi-main", Source: "database"},
		"an entry of the file":       {ID: "f1", Mirror: "npm-main", Source: "file"},
		"an entry of the type":       {ID: "14", Type: "npm", Source: "database"},
	} {
		ops.entry = e
		auditExpect(t, name, auditSend(h, http.MethodGet, "/mirrors/npm-main/deny/12/remove", nil),
			http.StatusNotFound, "no such entry")
	}
	ops.getErr = admin.NewProblem(admin.ProblemNotFound, "no entry")
	auditExpect(t, "an unknown entry", auditSend(h, http.MethodGet, "/mirrors/npm-main/allow/99/remove", nil),
		http.StatusNotFound, "no such entry")
	ops.getErr = errors.New("database")
	auditExpect(t, "an entry that cannot be read", auditSend(h, http.MethodGet,
		"/mirrors/npm-main/allow/99/remove", nil), http.StatusInternalServerError, "cannot read")
}

// TestEntriesUnreadableForms sends forms over the limit of a page, which the changes answer with 400.
func TestEntriesUnreadableForms(t *testing.T) {
	h := auditHandler(t, entriesAccount{}, &entriesOps{})
	big := url.Values{"reason": {strings.Repeat("x", 70<<10)}}
	for _, target := range []string{"/audit-log/verify", "/mirrors/npm-main/deny", "/mirrors/npm-main/deny/12/remove"} {
		auditExpect(t, target, auditSend(h, http.MethodPost, target, big), http.StatusBadRequest)
	}
}
