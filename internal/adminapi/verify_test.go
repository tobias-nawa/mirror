// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

func post(h http.Handler, target, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func verifyCore() *fakeCore {
	at := time.Date(2026, 12, 18, 14, 5, 0, 0, time.UTC)
	return &fakeCore{verification: admin.AuditVerification{Node: "node-1", Job: admin.Job{ID: "ABC", State: admin.JobDone,
		StartedAt: at, StartedBy: "token:1111222233334444", FinishedAt: at}, Checked: 4,
		Report: &audit.Report{Checked: 4, First: at, Last: at, Break: &audit.Break{ID: 9, Node: "node-1", Seq: 3, Time: at,
			Problem: "the entry does not match its hash: it was changed"}}}}
}

func TestVerifyAuditChain(t *testing.T) {
	f := verifyCore()
	h := Handler(Routes(f, Options{}), nil)
	head := `{"record":"head","node":"node-1","seq":2,"sha256":"` + strings.Repeat("a", 64) + `"}`
	w := post(h, "/api/v1/audit/verifications", "application/json",
		`{"since":"2026-12-01T00:00:00Z","until":"2026-12-02T00:00:00Z","heads":[`+head+`]}`)
	want := `{"id":"ABC","node":"node-1","state":"done","started_at":"2026-12-18T14:05:00Z",` +
		`"started_by":"token:1111222233334444","finished_at":"2026-12-18T14:05:00Z","checked":4,"report":{` +
		`"whole":false,"checked":4,"first":"2026-12-18T14:05:00Z","last":"2026-12-18T14:05:00Z","break":{` +
		`"node":"node-1","seq":3,"time":"2026-12-18T14:05:00Z","missing":false,` +
		`"problem":"the entry does not match its hash: it was changed"}}}`
	if w.Code != http.StatusAccepted || strings.TrimSpace(w.Body.String()) != want ||
		w.Header().Get("Location") != "/api/v1/audit/verifications/ABC" {
		t.Fatalf("%d %v\n%s\nwant\n%s", w.Code, w.Header(), w.Body, want)
	}
	r := f.verifyReq
	if r.Since != "2026-12-01T00:00:00Z" || r.Until != "2026-12-02T00:00:00Z" || len(r.Heads) != 1 ||
		r.Heads[0] != (admin.AuditHeadText{Record: "head", Node: "node-1", Seq: 2, SHA256: strings.Repeat("a", 64)}) {
		t.Errorf("request %+v", r)
	}
	f.verification.Report = &audit.Report{}
	f.verification.State = admin.JobRunning
	if w := serve(h, "GET", "/api/v1/audit/verifications/ABC"); w.Code != 200 || f.args[0] != "ABC" ||
		!strings.Contains(w.Body.String(), `"report":{"whole":true,"checked":0}`) {
		t.Errorf("getAuditVerification: %d %s", w.Code, w.Body)
	}
	f.verification.Report, f.verification.State, f.verification.Reason = nil, admin.JobFailed, admin.JobTimeLimit
	if w := serve(h, "GET", "/api/v1/audit/verifications/ABC"); w.Code != 200 ||
		!strings.Contains(w.Body.String(), `"state":"failed","reason":"time-limit"`) {
		t.Errorf("a failed check: %d %s", w.Code, w.Body)
	}
}

func TestVerifyAuditChainRefusesBodies(t *testing.T) {
	h := Handler(Routes(verifyCore(), Options{}), nil)
	for _, c := range []struct {
		contentType, body, code, pointer string
		status                           int
	}{
		{"text/plain", `{}`, "unsupported-media-type", "", 415},
		{"application/json", `{"since":1}`, "invalid-request", "/since", 400},
		{"application/json", `{"other":1}`, "invalid-request", "/other", 400},
		{"application/json", `{"heads":[],"heads":[]}`, "invalid-request", "/heads", 400},
		{"application/json", `{"since":null}`, "invalid-request", "/since", 400},
		{"application/json", `{"heads":[{"seq":1e400}]}`, "invalid-request", "/heads/0/seq", 400},
		{"application/json", `{"seq":1e400}`, "invalid-request", "/seq", 400},
		{"application/json", `{}x`, "invalid-request", "", 400},
		{"application/json", `{"since":"` + strings.Repeat("a", 1<<20) + `"}`, "request-too-large", "", 413},
	} {
		w := post(h, "/api/v1/audit/verifications", c.contentType, c.body)
		p := decodeProblem(t, w)
		if w.Code != c.status || p.Code != c.code {
			t.Errorf("%.40s: %d %+v", c.body, w.Code, p)
			continue
		}
		if (c.pointer == "") != (len(p.Errors) == 0) || (c.pointer != "" && p.Errors[0].Pointer != c.pointer) {
			t.Errorf("%.40s: errors %+v", c.body, p.Errors)
		}
	}
	f := verifyCore()
	f.readErr = admin.NewProblem(admin.ProblemJobRunning, "d")
	f.verification.ID = "RUN"
	h = Handler(Routes(f, Options{}), nil)
	if p := decodeProblem(t, post(h, "/api/v1/audit/verifications", "application/json", `{}`)); p.Code != "job-running" {
		t.Errorf("job-running: %+v", p)
	}
	if p := decodeProblem(t, serve(h, "GET", "/api/v1/audit/verifications/RUN")); p.Code != "job-running" {
		t.Errorf("getAuditVerification failure: %+v", p)
	}
}
