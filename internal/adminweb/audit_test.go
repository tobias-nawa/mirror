// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// auditAccount is the person of every request; without a caller the session is gone.
type auditAccount struct {
	Account
	noCaller bool
}

func (a auditAccount) Caller(context.Context) (user.Caller, bool) { return user.Caller{}, !a.noCaller }

func (a auditAccount) MirrorNames() []string { return []string{"npm-main"} }

func (a auditAccount) MirrorType(name string) string {
	if name == "npm-main" {
		return "npm"
	}
	return ""
}

// auditOps answers the audit log operations from its fields and records the queries it got.
type auditOps struct {
	Ops
	page       admin.AuditPage
	listErr    error
	queries    []admin.Query
	users      admin.UserPage
	usersErr   error
	entry      admin.AuditView
	entryErr   error
	started    admin.AuditVerification
	verifyErr  error
	verifyReq  admin.AuditVerifyRequest
	check      admin.AuditVerification
	checkErr   error
	checkedIDs []string
}

func (o *auditOps) ListAudit(_ context.Context, _ admin.Caller, q admin.Query) (admin.AuditPage, error) {
	o.queries = append(o.queries, q)
	return o.page, o.listErr
}

func (o *auditOps) ListUsers(context.Context, admin.Caller, admin.Query) (admin.UserPage, error) {
	return o.users, o.usersErr
}

func (o *auditOps) AuditEntry(context.Context, admin.Caller, string, string) (admin.AuditView, error) {
	return o.entry, o.entryErr
}

func (o *auditOps) VerifyAudit(_ context.Context, _ admin.Caller, body func(*admin.AuditVerifyRequest) error) (
	admin.AuditVerification, error) {
	if err := body(&o.verifyReq); err != nil {
		return admin.AuditVerification{}, err
	}
	return o.started, o.verifyErr
}

func (o *auditOps) AuditVerification(_ context.Context, _ admin.Caller, id string) (admin.AuditVerification,
	error) {
	o.checkedIDs = append(o.checkedIDs, id)
	return o.check, o.checkErr
}

// auditHandler builds the admin web UI on acc and ops for an admin.
func auditHandler(t *testing.T, acc Account, ops Ops) http.Handler {
	t.Helper()
	h, err := Handler(Options{Sessions: fakeSessions{state: ready}, Account: acc, Ops: ops, Text: catalog(t),
		Version: "0.4.0", Viewer: func(context.Context) (user.Viewer, bool) {
			return user.Viewer{Name: "bob", Role: "admin"}, true
		}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// auditSend sends a request to h; a form makes it a form post.
func auditSend(h http.Handler, method, target string, form url.Values) *httptest.ResponseRecorder {
	var r *http.Request
	if form != nil {
		r = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// auditExpect fails when w has another status, lacks one of texts, or sends the browser elsewhere than location.
func auditExpect(t *testing.T, name string, w *httptest.ResponseRecorder, status int, texts ...string) {
	t.Helper()
	if w.Code != status {
		t.Errorf("%s: %d, want %d\n%s", name, w.Code, status, w.Body)
		return
	}
	for _, s := range texts {
		if !strings.Contains(w.Body.String(), s) && w.Header().Get("Location") != s {
			t.Errorf("%s: lacks %q\n%v\n%s", name, s, w.Header(), w.Body)
		}
	}
}

var auditTime = time.Date(2026, 12, 18, 11, 58, 2, 0, time.UTC)

func auditRows() []admin.AuditView {
	return []admin.AuditView{
		{ID: 7, Seq: 7, Node: "node-1", Time: auditTime, Kind: "package.serve", Actor: "token:ab12", ActorName: "laptop",
			ActorOwner: "carol", Address: "203.0.113.41", Mirror: "npm-main", Package: "<b>vite</b>", Version: "8.4.4",
			Code: "ok"},
		{ID: 6, Seq: 6, Node: "node-1", Time: auditTime, Kind: "policy.deny", Actor: "user:3", ActorName: "alice",
			Reason: "malicious dependency"},
		{ID: 5, Seq: 5, Node: "node-1", Time: auditTime, Kind: "setting.change", Actor: "local:root"},
		{ID: 4, Seq: 4, Node: "node-1", Time: auditTime, Kind: "package.block", Actor: "address:198.51.100.7"},
		{ID: 3, Seq: 3, Node: "node-1", Time: auditTime, Kind: "feed.update", Actor: "system"},
	}
}

func TestAuditLog(t *testing.T) {
	ops := &auditOps{page: admin.AuditPage{Items: auditRows(), Next: "c1"}}
	h := auditHandler(t, auditAccount{}, ops)
	w := auditSend(h, http.MethodGet, "/audit-log?from=2026-12-18+00:00&to=2026-12-19+00:00&user=3&kind=policy.deny",
		nil)
	auditExpect(t, "the list", w, http.StatusOK, "2026-12-18 11:58:02", "token <bdi>laptop/carol</bdi>",
		"<bdi>alice</bdi>", "operator <bdi>root</bdi>", "<bdi>198.51.100.7</bdi>", ">system<",
		"&lt;b&gt;vite&lt;/b&gt;", "203.0.113.41", `href="/audit-log/node-1/7"`, "malicious dependency",
		`name="since" value="2026-12-18T00:00:00Z"`, "cursor=c1", "kind=policy.deny", "Older")
	if len(ops.queries) != 1 {
		t.Fatalf("%d queries", len(ops.queries))
	}
	if strings.Contains(w.Body.String(), "<b>vite") {
		t.Error("a package name is not escaped")
	}
	ops.page.Next = ""
	auditExpect(t, "the last page", auditSend(h, http.MethodGet, "/audit-log", nil), http.StatusOK,
		"<bdi>5</bdi> entries")
	ops.page.Items = nil
	auditExpect(t, "no entry", auditSend(h, http.MethodGet, "/audit-log?token=ab12&address=192.0.2.1", nil),
		http.StatusOK, "0 entries for this filter", "<th>Address</th>")
	ops.users = admin.UserPage{Items: []admin.UserView{{ID: 9, Name: "carol"}}}
	auditExpect(t, "a user by name", auditSend(h, http.MethodGet, "/audit-log?user=carol", nil), http.StatusOK)
}

func TestAuditLogRefused(t *testing.T) {
	ops := &auditOps{listErr: admin.NewProblem(admin.ProblemInvalidRequest, "version: one exact version")}
	h := auditHandler(t, auditAccount{}, ops)
	tests := []struct {
		name, target string
		status       int
		text         string
	}{
		{"a refused filter", "/audit-log?version=1.*", http.StatusBadRequest,
			"filter: <bdi>version: one exact version</bdi>"},
		{"a time without a form", "/audit-log?from=yesterday", http.StatusBadRequest, "2026-12-18 14:05"},
		{"a user and a token", "/audit-log?user=1&token=x", http.StatusBadRequest, "one of User and Token"},
		{"an unknown user", "/audit-log?user=nobody", http.StatusBadRequest, "no user <bdi>nobody</bdi>"},
	}
	for _, tt := range tests {
		w := auditSend(h, http.MethodGet, tt.target, nil)
		auditExpect(t, tt.name, w, tt.status, tt.text)
		if strings.Contains(w.Body.String(), "<table>") {
			t.Errorf("%s: rows under a refused filter", tt.name)
		}
	}
	ops.usersErr = admin.NewProblem(admin.ProblemForbidden, "users.read")
	auditExpect(t, "names without users.read", auditSend(h, http.MethodGet, "/audit-log?user=carol", nil),
		http.StatusBadRequest, "no user")
	gone := auditHandler(t, auditAccount{noCaller: true}, ops)
	for _, target := range []string{"/audit-log", "/audit-log?user=carol", "/audit-log/node-1/1",
		"/audit-log/verify/X"} {
		auditExpect(t, "no session: "+target, auditSend(gone, http.MethodGet, target, nil), http.StatusUnauthorized)
	}
	auditExpect(t, "no session: verify", auditSend(gone, http.MethodPost, "/audit-log/verify", url.Values{}),
		http.StatusUnauthorized, "chain not checked")
}

func TestAuditEntry(t *testing.T) {
	ops := &auditOps{entry: admin.AuditView{ID: 48211, Seq: 48211, Node: "node-1", Time: auditTime,
		Kind: "setting.change", Actor: "user:2", ActorName: "bob", Port: "admin", Address: "192.0.2.15",
		Mirror: "npm-main", Package: "next", Version: "16.5.2", File: "next-16.5.2.tgz", Code: "cooldown-active",
		WouldBlock: "cooldown-active", Reason: "<after the review>", Details: []byte(`{"cooldown":"3d -> 7d"}`),
		Prev: "5be1e2a0", Hash: "aa"}}
	h := auditHandler(t, auditAccount{}, ops)
	auditExpect(t, "an entry", auditSend(h, http.MethodGet, "/audit-log/node-1/48211", nil), http.StatusOK,
		"setting.change", "<bdi>bob</bdi> admin 192.0.2.15", "next-16.5.2.tgz", "Dry run code",
		"&lt;after the review&gt;", "3d -&gt; 7d", "sequence <bdi>48211</bdi>", "sha256 5be1e2a0")
	ops.entryErr = admin.NewProblem(admin.ProblemNotFound, "no entry")
	auditExpect(t, "no entry", auditSend(h, http.MethodGet, "/audit-log/node-1/9", nil), http.StatusNotFound,
		"cannot read: <bdi>no entry</bdi>")
}

func TestAuditChain(t *testing.T) {
	ops := &auditOps{started: admin.AuditVerification{Job: admin.Job{ID: "JOB1", State: admin.JobRunning}}}
	h := auditHandler(t, auditAccount{}, ops)
	w := auditSend(h, http.MethodPost, "/audit-log/verify", url.Values{"since": {"2026-12-18T00:00:00Z"}})
	auditExpect(t, "a check", w, http.StatusSeeOther, "/audit-log/verify/JOB1")
	if ops.verifyReq.Since != "2026-12-18T00:00:00Z" || ops.verifyReq.Until != "" {
		t.Errorf("the range of the check: %+v", ops.verifyReq)
	}
	ops.verifyErr = &admin.Problem{Code: admin.ProblemJobRunning, Detail: "one runs",
		Existing: "/api/v1/audit/verifications/JOB0"}
	auditExpect(t, "a check while one runs", auditSend(h, http.MethodPost, "/audit-log/verify", url.Values{}),
		http.StatusSeeOther, "/audit-log/verify/JOB0")
	ops.verifyErr = errors.New("database")
	auditExpect(t, "a check that cannot start", auditSend(h, http.MethodPost, "/audit-log/verify", url.Values{}),
		http.StatusInternalServerError, "chain not checked")

	ops.check = admin.AuditVerification{Job: admin.Job{ID: "JOB1", State: admin.JobRunning}, Checked: 12}
	auditExpect(t, "a running check", auditSend(h, http.MethodGet, "/audit-log/verify/JOB1", nil), http.StatusOK,
		`hx-get="/audit-log/verify/JOB1"`, `hx-trigger="every 1s"`, `hx-select="#chain"`, "<bdi>12</bdi> entries")
	ops.check = admin.AuditVerification{Job: admin.Job{ID: "JOB1", State: admin.JobFailed, Reason: "time-limit"}}
	auditExpect(t, "a failed check", auditSend(h, http.MethodGet, "/audit-log/verify/JOB1", nil), http.StatusOK,
		"check failed: <bdi>time-limit</bdi>")
	done := admin.AuditVerification{Job: admin.Job{ID: "JOB1", State: admin.JobDone}, Checked: 7}
	ops.check = done
	if err := setReport(&ops.check, false); err != nil {
		t.Fatal(err)
	}
	w = auditSend(h, http.MethodGet, "/audit-log/verify/JOB1", nil)
	auditExpect(t, "a whole chain", w, http.StatusOK, "whole   <bdi>7</bdi> entries checked")
	if strings.Contains(w.Body.String(), "hx-get") {
		t.Error("a finished check still polls")
	}
	ops.check = done
	if err := setReport(&ops.check, true); err != nil {
		t.Fatal(err)
	}
	auditExpect(t, "a broken chain", auditSend(h, http.MethodGet, "/audit-log/verify/JOB1", nil), http.StatusOK,
		"! <span", "broken at <bdi>2026-12-18 11:58:02</bdi>", "<bdi>it was changed</bdi>")
	ops.checkErr = admin.NewProblem(admin.ProblemNotFound, "no check")
	auditExpect(t, "no check", auditSend(h, http.MethodGet, "/audit-log/verify/JOB9", nil), http.StatusNotFound,
		"cannot read")
}

// setReport gives v a report of 7 entries, broken at an entry that was changed or whole. The report is a type of
// the audit log package, which this package does not import (docs/concepts/06-architecture.md, "Layer rules"), so
// it is filled by its field names.
func setReport(v *admin.AuditVerification, broken bool) error {
	rv := reflect.ValueOf(v).Elem().FieldByName("Report")
	if !rv.IsValid() {
		return errors.New("the verification has no report")
	}
	r := reflect.New(rv.Type().Elem())
	r.Elem().FieldByName("Checked").SetInt(7)
	r.Elem().FieldByName("First").Set(reflect.ValueOf(auditTime.Add(-time.Hour)))
	r.Elem().FieldByName("Last").Set(reflect.ValueOf(auditTime))
	if broken {
		b := r.Elem().FieldByName("Break")
		nb := reflect.New(b.Type().Elem())
		nb.Elem().FieldByName("Node").SetString("node-1")
		nb.Elem().FieldByName("Seq").SetInt(48211)
		nb.Elem().FieldByName("Time").Set(reflect.ValueOf(auditTime))
		nb.Elem().FieldByName("Problem").SetString("it was changed")
		b.Set(nb)
	}
	rv.Set(r)
	return nil
}
