// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
// {n} becomes a number that differs on every call, so a create never meets the entry of an earlier call.
var writeBodies = map[string]string{
	"verifyAuditChain": `{"since":"2000-01-01T00:00:00Z","heads":[]}`,
	"createDenyEntry":  `{"type":"npm","package":"deny-{n}","version":"1.0.0","reason":"contract test"}`,
	"createAllowEntry": `{"type":"npm","package":"allow-{n}","version":"1.0.0","reason":"contract test"}`,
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

// call sends the operation of r with its sample body. An operation of needsIfMatch gets the If-Match of a GET of
// its object, unless headers name one. When it started a job, call waits until the job ended, so the next call of the test does
// not find it running.
func (e *apiEnv) call(t *testing.T, h http.Handler, r builtRoute, token string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	target := e.target(t, r.pattern)
	if op := loadSchema(t).op(r.op); needsIfMatch(op) && !slices.Contains(headers, "If-Match") {
		headers = append(headers, "If-Match", send(h, http.MethodGet, objectPath(op, target),
			e.readToken(t)).Header().Get("ETag"))
	}
	return e.callAt(t, h, r, target, token, headers...)
}

// readToken returns a token that reads every object, made once per environment.
func (e *apiEnv) readToken(t *testing.T) string {
	t.Helper()
	if e.reader == "" {
		e.reader = e.token(t, "reader", allScopes()...)
	}
	return e.reader
}

// entryID adds an entry to the list at base, such as /api/v1/deny-entries, and returns its id, for the path of
// an operation on one entry.
func (e *apiEnv) entryID(t *testing.T, base string) string {
	t.Helper()
	op := "createDenyEntry"
	if strings.Contains(base, "allow") {
		op = "createAllowEntry"
	}
	w := sendBody(e.admin, http.MethodPost, base, e.readToken(t), e.sample(op), "Content-Type", "application/json")
	loc := w.Header().Get("Location")
	if w.Code != http.StatusCreated || !strings.HasPrefix(loc, base+"/") {
		t.Fatalf("add an entry to %s: %d %s", base, w.Code, w.Body)
	}
	return strings.TrimPrefix(loc, base+"/")
}

// sample returns the sample body of op with a new number for {n}, and for {soon} and {sooner} two times within
// the cooldown that the decider of the tests reports, the later one first.
func (e *apiEnv) sample(op string) string {
	e.samples++
	now := time.Now().UTC()
	return strings.NewReplacer("{n}", strconv.Itoa(e.samples),
		"{soon}", now.Add(12*time.Hour).Format(time.RFC3339),
		"{sooner}", now.Add(6*time.Hour).Format(time.RFC3339)).Replace(writeBodies[op])
}

// callAt is call with the path target.
func (e *apiEnv) callAt(t *testing.T, h http.Handler, r builtRoute, target, token string,
	headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	_, ok := writeBodies[r.op]
	body := e.sample(r.op)
	if ok {
		headers = append(headers, "Content-Type", bodyType(r.method))
	}
	w := sendBody(h, r.method, target, token, body, headers...)
	if loc := w.Header().Get("Location"); w.Code == http.StatusAccepted && loc != "" {
		e.waitJob(t, h, loc, token)
	}
	return w
}

// bodyType is the media type of a request body: a PATCH takes a JSON merge patch (docs/concepts/08-api.md).
func bodyType(method string) string {
	if method == http.MethodPatch {
		return "application/merge-patch+json"
	}
	return "application/json"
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
	t.Parallel()
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", allScopes()...)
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
	t.Parallel()
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", allScopes()...)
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
			{bodyType(r.method), `{"zz_unknown":1}`, "invalid-request", http.StatusBadRequest},
			{bodyType(r.method), `{"zz":1,"zz":1}`, "invalid-request", http.StatusBadRequest},
			{bodyType(r.method), `{"zz":"` + strings.Repeat("a", 1<<20) + `"}`, "request-too-large",
				http.StatusRequestEntityTooLarge},
		} {
			target := e.target(t, r.pattern)
			before := e.lastAudit(t)
			w := sendBody(e.handlerOf(r), r.method, target, tok, c.body, "Content-Type", c.contentType)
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

// needsIfMatch reports whether op changes an object that has an ETag: every PATCH, every DELETE but evictBlob,
// whose blob is node state, and every action, a POST to a word after a path parameter that changes something, such
// as approveExemptionRequest (docs/concepts/08-api.md, "Changes").
func needsIfMatch(op schemaOp) bool {
	switch op.method {
	case http.MethodPatch:
		return true
	case http.MethodDelete:
		return op.id != "evictBlob"
	case http.MethodPost:
		i := strings.LastIndex(op.path, "/")
		return strings.HasSuffix(op.path[:i], "}") && op.auditKind != "none"
	}
	return false
}

// objectPath is the path of the GET of the object that op at target changes: the path itself, or for an action the
// path without its last word.
func objectPath(op schemaOp, target string) string {
	if op.method == http.MethodPost {
		return target[:strings.LastIndex(target, "/")]
	}
	return target
}

// TestChangesDeclareIfMatch: every operation of needsIfMatch declares If-Match in the schema, and no other does.
func TestChangesDeclareIfMatch(t *testing.T) {
	t.Parallel()
	s := loadSchema(t)
	actions := 0
	for _, op := range s.ops {
		declared := slices.Contains(op.headers, "If-Match")
		if needsIfMatch(op) != declared {
			t.Errorf("%s %s: If-Match declared %v, needed %v", op.method, op.path, declared, needsIfMatch(op))
		}
		if op.method == http.MethodPost && declared {
			actions++
		}
	}
	// The schema has actions; a change of the rule above that finds none checks nothing.
	if actions == 0 {
		t.Error("no action takes If-Match")
	}
}

// TestStaleIfMatch sends every built operation that takes If-Match a stale ETag: it gets precondition-failed,
// changes nothing, and the ETag of the object stays; without If-Match it gets precondition-required.
func TestStaleIfMatch(t *testing.T) {
	t.Parallel()
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", allScopes()...)
	want, tested := 0, 0
	for _, r := range e.writeRoutes() {
		op := s.op(r.op)
		if needsIfMatch(op) {
			want++
		}
		if !slices.Contains(op.headers, "If-Match") {
			continue
		}
		tested++
		target := e.target(t, r.pattern)
		etag := func() string {
			w := send(e.handlerOf(r), http.MethodGet, objectPath(op, target), tok)
			if w.Code != http.StatusOK || w.Header().Get("ETag") == "" {
				t.Fatalf("GET of the object of %s: %d %s", r.op, w.Code, w.Body)
			}
			return w.Header().Get("ETag")
		}
		before, audit := etag(), e.lastAudit(t)
		w := e.callAt(t, e.handlerOf(r), r, target, tok, "If-Match", `"stale"`)
		if w.Code != http.StatusPreconditionFailed || problemCode(w.Body.Bytes()) != "precondition-failed" {
			t.Errorf("%s with a stale If-Match: %d %s", r.op, w.Code, w.Body)
		}
		if e.lastAudit(t) != audit || etag() != before {
			t.Errorf("%s with a stale If-Match changed the object or wrote to the audit log", r.op)
		}
		if w := e.callAt(t, e.handlerOf(r), r, target, tok); w.Code != http.StatusPreconditionRequired {
			t.Errorf("%s without If-Match: %d %s", r.op, w.Code, w.Body)
		}
	}
	if tested != want {
		t.Errorf("%d built operations need If-Match, %d were tested", want, tested)
	}
}

// TestETagIsTheHashOfTheAnswer: the ETag of an entry, a request, or an exemption is the first 32 hex digits of the sha256 of the answer of its
// GET without the member etag (docs/concepts/08-api.md, "Changes"), and the answer carries it as etag too.
func TestETagIsTheHashOfTheAnswer(t *testing.T) {
	t.Parallel()
	e := newAPIEnv(t, true)
	for _, pattern := range []string{"/api/v1/deny-entries/{id}", "/api/v1/allow-entries/{id}",
		"/api/v1/me/exemption-requests/{id}", "/api/v1/exemption-requests/{id}", "/api/v1/exemptions/{id}"} {
		base := e.target(t, pattern)
		w := send(e.admin, http.MethodGet, base, e.readToken(t))
		body := strings.TrimSpace(w.Body.String())
		i := strings.LastIndex(body, `,"etag":`)
		if w.Code != http.StatusOK || i < 0 {
			t.Fatalf("%s: %d %s", base, w.Code, body)
		}
		sum := sha256.Sum256([]byte(body[:i] + "}"))
		want := `"` + hex.EncodeToString(sum[:16]) + `"`
		if w.Header().Get("ETag") != want || body[i:] != `,"etag":`+strconv.Quote(want)+"}" {
			t.Errorf("%s: ETag %s, want %s: %s", base, w.Header().Get("ETag"), want, body)
		}
	}
}
