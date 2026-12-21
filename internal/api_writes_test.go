// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The contract test of the operations that take a body or change something: their bodies, their audit kinds, and
// If-Match.

// writeBodies are the request bodies that the contract tests send to a built operation. A built operation whose
// schema has a requestBody needs an entry here, so that every test reaches it with a body it accepts.
var writeBodies = map[string]string{
	"verifyAuditChain": `{"since":"2000-01-01T00:00:00Z","heads":[]}`,
}

// successStatus returns the lowest 2xx status of op in the schema.
func successStatus(op schemaOp) int {
	best := 0
	for code := range op.responses {
		if n, err := strconv.Atoi(code); err == nil && n >= 200 && n < 300 && (best == 0 || n < best) {
			best = n
		}
	}
	return best
}

// sendBody sends a request with a body to h; headers are pairs of name and value.
func sendBody(h http.Handler, method, target, token, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// call sends the operation of r with its sample body. When it started a job, call waits until the job ended, so the
// next call of the test does not find it running.
func (e *apiEnv) call(t *testing.T, h http.Handler, r builtRoute, token string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	body, ok := writeBodies[r.op]
	if ok {
		headers = append(headers, "Content-Type", "application/json")
	}
	w := sendBody(h, r.method, e.target(t, r.pattern), token, body, headers...)
	if loc := w.Header().Get("Location"); w.Code == http.StatusAccepted && loc != "" {
		e.waitJob(t, h, loc, token)
	}
	return w
}

// waitJob reads the job at path until its state is not running.
func (e *apiEnv) waitJob(t *testing.T, h http.Handler, path, token string) {
	t.Helper()
	for range 500 {
		var job struct {
			State string `json:"state"`
		}
		w := send(h, http.MethodGet, path, token)
		if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil || w.Code != http.StatusOK {
			t.Fatalf("job %s: %d %s", path, w.Code, w.Body)
		}
		if job.State != "running" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the job %s does not end", path)
}

// verificationID starts a chain check once and returns its id, for the path of getAuditVerification.
func (e *apiEnv) verificationID(t *testing.T) string {
	t.Helper()
	if e.verifyID != "" {
		return e.verifyID
	}
	tok := e.token(t, "verify", auth.AuditRead)
	w := sendBody(e.admin, http.MethodPost, "/api/v1/audit/verifications", tok, `{}`, "Content-Type", "application/json")
	loc := w.Header().Get("Location")
	if w.Code != http.StatusAccepted || loc == "" {
		t.Fatalf("start a chain check: %d %s", w.Code, w.Body)
	}
	e.waitJob(t, e.admin, loc, tok)
	e.verifyID = loc[strings.LastIndex(loc, "/")+1:]
	return e.verifyID
}

// writeRoutes returns the built operations that are not GET, with their handler.
func (e *apiEnv) writeRoutes() []builtRoute {
	var out []builtRoute
	for _, r := range e.builtRoutes() {
		if r.method != http.MethodGet {
			out = append(out, r)
		}
	}
	return out
}

func (e *apiEnv) handlerOf(r builtRoute) http.Handler {
	if r.adminPort {
		return e.admin
	}
	return e.user
}

// lastAudit returns the id of the newest audit log entry of the node.
func (e *apiEnv) lastAudit(t *testing.T) int64 {
	t.Helper()
	id, err := e.st.LastAuditID(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestWritesRecordTheirAuditKind calls every built write: one whose x-mirror-audit-kind is none writes no audit
// log entry, and every other writes an entry of its kind.
func TestWritesRecordTheirAuditKind(t *testing.T) {
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", machineScopes()...)
	for _, r := range e.writeRoutes() {
		op := s.op(r.op)
		before := e.lastAudit(t)
		if w := e.call(t, e.handlerOf(r), r, tok); w.Code != successStatus(op) {
			t.Errorf("%s: %d %s", r.op, w.Code, w.Body)
			continue
		}
		rows, err := e.st.AuditEntries(context.Background(), store.AuditFilter{},
			store.AuditPage{After: before, Oldest: true, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		var kinds []string
		for _, row := range rows {
			kinds = append(kinds, row.Kind)
		}
		switch {
		case op.auditKind == "":
			t.Errorf("%s changes something and names no x-mirror-audit-kind", r.op)
		case op.auditKind == "none" && len(kinds) != 0:
			t.Errorf("%s has the audit kind none, but wrote %v", r.op, kinds)
		case op.auditKind != "none" && !slices.Contains(kinds, op.auditKind):
			t.Errorf("%s wrote %v, want an entry of %s", r.op, kinds, op.auditKind)
		}
	}
}

// TestWriteBodies sends every built operation that takes a body a body of another type, an unknown member, a
// member twice, and a body over 1 MiB; each answer is the problem of the schema.
func TestWriteBodies(t *testing.T) {
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", machineScopes()...)
	for _, r := range e.builtRoutes() {
		op := s.op(r.op)
		_, hasBody := op.raw["requestBody"]
		if _, sample := writeBodies[r.op]; hasBody != sample {
			t.Errorf("%s: a request body in the schema: %v, a sample body in this test: %v", r.op, hasBody, sample)
			continue
		}
		if !hasBody {
			continue
		}
		for _, c := range []struct {
			contentType, body, code string
			status                  int
		}{
			{"text/plain", writeBodies[r.op], "unsupported-media-type", http.StatusUnsupportedMediaType},
			{"application/json", `{"zz_unknown":1}`, "invalid-request", http.StatusBadRequest},
			{"application/json", `{"zz":1,"zz":1}`, "invalid-request", http.StatusBadRequest},
			{"application/json", `{"zz":"` + strings.Repeat("a", 1<<20) + `"}`, "request-too-large",
				http.StatusRequestEntityTooLarge},
		} {
			before := e.lastAudit(t)
			w := sendBody(e.handlerOf(r), r.method, e.target(t, r.pattern), tok, c.body, "Content-Type", c.contentType)
			if w.Code != c.status || problemCode(w.Body.Bytes()) != c.code {
				t.Errorf("%s with %.30q: %d %s", r.op, c.body, w.Code, w.Body)
			}
			if err := s.checkAnswer(op, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes()); err != nil {
				t.Errorf("%s: %v", r.op, err)
			}
			if e.lastAudit(t) != before {
				t.Errorf("%s: a refused body wrote to the audit log", r.op)
			}
		}
	}
}

// TestStaleIfMatch sends every built operation that takes If-Match a stale ETag: it gets precondition-failed and
// changes nothing, and without If-Match it gets precondition-required.
func TestStaleIfMatch(t *testing.T) {
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", machineScopes()...)
	for _, r := range e.writeRoutes() {
		op := s.op(r.op)
		if !slices.Contains(op.headers, "If-Match") {
			continue
		}
		before := e.lastAudit(t)
		w := e.call(t, e.handlerOf(r), r, tok, "If-Match", `"stale"`)
		if w.Code != http.StatusPreconditionFailed || problemCode(w.Body.Bytes()) != "precondition-failed" {
			t.Errorf("%s with a stale If-Match: %d %s", r.op, w.Code, w.Body)
		}
		if e.lastAudit(t) != before {
			t.Errorf("%s with a stale If-Match wrote to the audit log", r.op)
		}
		if w := e.call(t, e.handlerOf(r), r, tok); w.Code != http.StatusPreconditionRequired {
			t.Errorf("%s without If-Match: %d %s", r.op, w.Code, w.Body)
		}
	}
}
