// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/service"
)

// The contract test of docs/concepts/08-api.md: every route in code against api/openapi.yaml. The schema is the
// source of truth; an operation of the schema without a route is listed as missing and does not fail the test.

// builtRoute is a route of one of the two API routers, with the port it is on.
type builtRoute struct {
	method, pattern, op string
	params              []string
	adminPort           bool
}

func (e *apiEnv) builtRoutes() []builtRoute {
	var out []builtRoute
	for _, r := range e.userRT {
		out = append(out, builtRoute{r.Method, r.Pattern, r.Operation, r.Params, false})
	}
	for _, r := range e.adminRT {
		out = append(out, builtRoute{r.Method, r.Pattern, r.Operation, r.Params, true})
	}
	return out
}

func TestSchemaUsesKnownKeywords(t *testing.T) {
	s := loadSchema(t)
	schemas := s.doc["components"].(map[string]any)["schemas"].(map[string]any)
	for name, sc := range schemas {
		if err := checkKeywords("#/components/schemas/"+name, sc); err != nil {
			t.Error(err)
		}
	}
	for _, op := range s.ops {
		if op.id == "" || op.tag == "" {
			t.Errorf("%s %s: an operation needs an operationId and one tag", op.method, op.path)
		}
		if (op.tag == "admin-api") != op.adminOnly {
			t.Errorf("%s: the tag %q does not fit its servers", op.id, op.tag)
		}
	}
}

// checkKeywords walks a schema and refuses a keyword that the validator does not know.
func checkKeywords(at string, v any) error {
	m, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: a schema is a map", at)
	}
	for k, c := range m {
		if !slices.Contains(schemaKeywords, k) && !slices.Contains(schemaAnnotations, k) &&
			!strings.HasPrefix(k, "x-mirror-") {
			return fmt.Errorf("%s: the keyword %q is not known to the validator", at, k)
		}
		var subs []any
		switch k {
		case "items", "propertyNames":
			subs = []any{c}
		case "additionalProperties":
			if _, isBool := c.(bool); !isBool {
				subs = []any{c}
			}
		case "oneOf":
			subs = c.([]any)
		case "properties":
			for _, p := range c.(map[string]any) {
				subs = append(subs, p)
			}
		}
		for _, s := range subs {
			if err := checkKeywords(at+"/"+k, s); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestRoutesMatchSchema(t *testing.T) {
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	built := map[string]bool{}
	for _, r := range e.builtRoutes() {
		op := s.op(r.op)
		switch {
		case op.id == "":
			t.Errorf("the route %s %s has the operation %q, which the schema does not have", r.method, r.pattern,
				r.op)
			continue
		case op.method != r.method || op.path != r.pattern:
			t.Errorf("%s: the route is %s %s, the schema says %s %s", r.op, r.method, r.pattern, op.method, op.path)
		case op.adminOnly != r.adminPort:
			t.Errorf("%s: the route is on the wrong router (admin port only: %v)", r.op, op.adminOnly)
		}
		params := slices.Clone(r.params)
		sort.Strings(params)
		if !slices.Equal(params, op.query) {
			t.Errorf("%s: the query parameters are %v, the schema says %v", r.op, params, op.query)
		}
		built[r.op] = true
	}
	var missing []string
	for _, op := range s.ops {
		if !built[op.id] {
			missing = append(missing, op.id)
		}
	}
	t.Logf("%d of %d operations built; not built yet: %s", len(built), len(s.ops), strings.Join(missing, ", "))
}

// TestAdminRoutesOnlyOnTheAdminPort sends every operation of the admin API to the user port and to the repository
// port, and every operation of the user API to the repository port: none of them may be served there.
func TestAdminRoutesOnlyOnTheAdminPort(t *testing.T) {
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", allScopes()...)
	for _, op := range s.ops {
		target := samplePath(op.path)
		if op.adminOnly {
			if w := send(e.user, op.method, target, tok); w.Code != http.StatusNotFound &&
				w.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s on the user port: %d, want 404 or 405", op.id, w.Code)
			}
		}
		if w := send(e.repo, op.method, target, tok); w.Code < 400 {
			t.Errorf("%s on the repository port: %d, want an error", op.id, w.Code)
		}
	}
	if e.repoHits != 0 {
		t.Errorf("the repository port passed %d API requests to its core", e.repoHits)
	}
}

// TestAnswersMatchSchema calls every built operation with a token that has every scope and checks the answer, and
// every problem it can give here, against the schema.
func TestAnswersMatchSchema(t *testing.T) {
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", allScopes()...)
	for _, r := range e.builtRoutes() {
		op := s.op(r.op)
		h := e.user
		if r.adminPort {
			h = e.admin
		}
		for _, c := range []struct {
			token string
			want  int
		}{{tok, successStatus(op)}, {"", http.StatusUnauthorized}} {
			if c.want == http.StatusUnauthorized && op.security == nil {
				continue
			}
			w := e.call(t, h, r, c.token)
			if w.Code != c.want {
				t.Errorf("%s: %d, want %d: %s", r.op, w.Code, c.want, w.Body)
				continue
			}
			if err := s.checkAnswer(op, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes()); err != nil {
				t.Errorf("%s: %v", r.op, err)
			}
		}
		w := sendBody(h, op.method, withParam(e.target(t, r.pattern), "unknown=1"), tok, writeBodies[r.op],
			"Content-Type", "application/json")
		if err := s.checkAnswer(op, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes()); err != nil ||
			w.Code != http.StatusBadRequest {
			t.Errorf("%s with an unknown parameter: %d, %v %s", r.op, w.Code, err, w.Body)
		}
	}
}

// checkAnswer validates an answer against the response of op for its status.
func (s *schema) checkAnswer(op schemaOp, status int, contentType string, body []byte) error {
	resp, ok := op.responses[strconv.Itoa(status)]
	if !ok {
		if resp, ok = op.responses["default"]; !ok {
			return fmt.Errorf("the status %d is not in the schema", status)
		}
	}
	m := resp.(map[string]any)
	if ref, ok := m["$ref"].(string); ok {
		target, err := s.v.resolve(ref)
		if err != nil {
			return err
		}
		m = target.(map[string]any)
	}
	content, _ := m["content"].(map[string]any)
	if content == nil && contentType == "" && len(body) == 0 {
		// A response without content in the schema, such as 204, and an answer without a body.
		return nil
	}
	media, ok := content[contentType].(map[string]any)
	if !ok {
		return fmt.Errorf("the content type %q of status %d is not in the schema", contentType, status)
	}
	switch {
	case contentType == "application/jsonl":
		return s.checkLines(body, media["x-mirror-line-schema"])
	case !strings.Contains(contentType, "json"):
		return s.v.validate("", string(body), media["schema"])
	}
	return s.v.validateJSON(body, media["schema"])
}

// checkLines validates each line of a JSON Lines body against the schema of a line.
func (s *schema) checkLines(body []byte, line any) error {
	if line == nil {
		return fmt.Errorf("JSON Lines without x-mirror-line-schema")
	}
	if len(body) == 0 || body[len(body)-1] != '\n' {
		return fmt.Errorf("JSON Lines that do not end with a newline: %.80q", body)
	}
	for i, l := range bytes.Split(body[:len(body)-1], []byte("\n")) {
		if err := s.v.validateJSON(l, line); err != nil {
			return fmt.Errorf("line %d %.300s: %w", i+1, l, err)
		}
	}
	return nil
}

func TestScopesOfEveryOperation(t *testing.T) {
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	for _, r := range e.builtRoutes() {
		op := s.op(r.op)
		h := e.user
		if r.adminPort {
			h = e.admin
		}
		switch {
		case op.security == nil:
			if w := e.call(t, h, r, ""); w.Code != successStatus(op) {
				t.Errorf("%s is public, but answers %d without a token", r.op, w.Code)
			}
			continue
		case len(op.security[0]) == 0:
			// An API token has at least one scope; metrics.read is one that no operation of the API needs.
			if w := e.call(t, h, r, e.token(t, r.op+"-any", auth.MetricsRead)); w.Code != successStatus(op) {
				t.Errorf("%s needs any token, but answers %d to a token with metrics.read", r.op, w.Code)
			}
			if w := send(h, op.method, e.target(t, r.pattern), e.pullToken(t)); w.Code != http.StatusUnauthorized {
				t.Errorf("%s answers %d to a pull token, want 401", r.op, w.Code)
			}
			continue
		}
		var rest []auth.Scope
		for _, sc := range machineScopes() {
			if !slices.ContainsFunc(op.security, func(l []string) bool { return slices.Contains(l, string(sc)) }) {
				rest = append(rest, sc)
			}
		}
		w := send(h, op.method, e.target(t, r.pattern), e.token(t, r.op+"-rest", rest...))
		if w.Code != http.StatusForbidden || problemCode(w.Body.Bytes()) != "forbidden" {
			t.Errorf("%s with every other scope: %d %s, want 403 forbidden", r.op, w.Code, w.Body)
		}
		for _, l := range op.security {
			scopes := make([]auth.Scope, 0, len(l))
			for _, sc := range l {
				scopes = append(scopes, auth.Scope(sc))
			}
			e.scope = l[0]
			if w := e.call(t, h, r, e.token(t, r.op+"-ok", scopes...)); w.Code != successStatus(op) {
				t.Errorf("%s with %v: %d %s", r.op, l, w.Code, w.Body)
			}
			e.scope = ""
		}
	}
}

func problemCode(body []byte) string {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &p)
	return p.Code
}

// TestEveryOperationRefusesCrossOrigin sends every built operation as a browser sends a request from another site.
func TestEveryOperationRefusesCrossOrigin(t *testing.T) {
	s := loadSchema(t)
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", allScopes()...)
	for _, r := range e.builtRoutes() {
		h := e.user
		if r.adminPort {
			h = e.admin
		}
		for _, hdr := range [][]string{{"Sec-Fetch-Site", "cross-site"}, {"Origin", "https://evil.example"}} {
			w := send(h, r.method, e.target(t, r.pattern), tok, hdr...)
			if w.Code != http.StatusForbidden || problemCode(w.Body.Bytes()) != "cross-origin" {
				t.Errorf("%s with %s: %d %s, want 403 cross-origin", r.op, hdr[0], w.Code, w.Body)
			}
			if err := s.checkAnswer(s.op(r.op), w.Code, w.Header().Get("Content-Type"), w.Body.Bytes()); err != nil {
				t.Errorf("%s: %v", r.op, err)
			}
		}
	}
}

// TestNoSecretInAnswers calls every built operation and looks for every secret the node holds in the answers:
// token values, hashes of token secrets, password hashes, and the paths of the data folder.
func TestNoSecretInAnswers(t *testing.T) {
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", allScopes()...)
	_ = e.pullToken(t)
	for _, r := range e.builtRoutes() {
		h := e.user
		if r.adminPort {
			h = e.admin
		}
		body := e.call(t, h, r, tok).Body.String()
		for _, sec := range e.secrets {
			if strings.Contains(body, sec) {
				t.Errorf("%s returns a secret", r.op)
			}
		}
		if strings.Contains(body, filepath.ToSlash(os.TempDir())) || strings.Contains(body, "mirror.db") {
			t.Errorf("%s returns a host path: %s", r.op, body)
		}
	}
}

// TestSetupModeOnEveryRoute checks that every route answers setup-mode while no user exists.
func TestSetupModeOnEveryRoute(t *testing.T) {
	e := newAPIEnv(t, false)
	tok := e.token(t, "all", machineScopes()...)
	for _, r := range e.builtRoutes() {
		h := e.user
		if r.adminPort {
			h = e.admin
		}
		if w := send(h, r.method, samplePath(r.pattern), tok); problemCode(w.Body.Bytes()) != "setup-mode" ||
			w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d %s, want 503 setup-mode", r.op, w.Code, w.Body)
		}
	}
}

var problemHeading = regexp.MustCompile(`(?m)^## ([a-z][a-z-]*)$`)

// TestProblemCodesAgree compares the codes of the code, the enum of the schema, and the headings of
// docs/use/api-problems.md, which the type URIs point at.
func TestProblemCodesAgree(t *testing.T) {
	s := loadSchema(t)
	var inSchema []string
	codes := s.doc["components"].(map[string]any)["schemas"].(map[string]any)["ProblemCode"].(map[string]any)
	for _, c := range codes["enum"].([]any) {
		inSchema = append(inSchema, c.(string))
	}
	data, err := os.ReadFile(filepath.Join("..", "docs", "use", "api-problems.md"))
	if err != nil {
		t.Fatal(err)
	}
	var inDoc []string
	for _, m := range problemHeading.FindAllStringSubmatch(string(data), -1) {
		inDoc = append(inDoc, m[1])
	}
	inCode := service.ProblemCodes()
	for _, l := range [][]string{inSchema, inDoc, inCode} {
		sort.Strings(l)
	}
	if !slices.Equal(inCode, inSchema) || !slices.Equal(inCode, inDoc) {
		t.Errorf("the problem codes differ:\ncode   %v\nschema %v\ndoc    %v", inCode, inSchema, inDoc)
	}
	for _, c := range inCode {
		p := service.NewProblem(c, "x")
		if !strings.HasSuffix(p.Type(), "/docs/use/api-problems.md#"+c) {
			t.Errorf("%s: the type %s does not point at its heading", c, p.Type())
		}
	}
}

// TestAuditKindsAgree: the enum AuditKind of the schema holds every kind of the audit log, so that every line of an
// export and every entry of the API matches it.
func TestAuditKindsAgree(t *testing.T) {
	s := loadSchema(t)
	var inSchema, inCode []string
	kinds := s.doc["components"].(map[string]any)["schemas"].(map[string]any)["AuditKind"].(map[string]any)
	for _, k := range kinds["enum"].([]any) {
		inSchema = append(inSchema, k.(string))
	}
	for _, k := range audit.Kinds() {
		inCode = append(inCode, string(k))
	}
	sort.Strings(inSchema)
	sort.Strings(inCode)
	if !slices.Equal(inSchema, inCode) {
		t.Errorf("the audit kinds differ:\ncode   %v\nschema %v", inCode, inSchema)
	}
}

// TestCookiesThatAParserSkips: a session cookie after the parts that http.Request.Cookies reads, and a Cookie
// header without a name, are refused on every route; a path that is not clean gets 404 and no redirect.
func TestCookiesThatAParserSkips(t *testing.T) {
	e := newAPIEnv(t, true)
	tok := e.token(t, "all", allScopes()...)
	flood := "mirror_admin=abc" + strings.Repeat(";", 4000)
	for _, r := range e.builtRoutes() {
		h := e.user
		if r.adminPort {
			h = e.admin
		}
		for _, cookie := range []string{flood, ";;;"} {
			w := send(h, r.method, r.pattern, tok, "Cookie", cookie)
			if w.Code != http.StatusForbidden || problemCode(w.Body.Bytes()) != "session-on-api" {
				t.Errorf("%s with %.20q: %d %s", r.op, cookie, w.Code, w.Body)
			}
		}
	}
	for _, h := range []http.Handler{e.user, e.admin} {
		w := send(h, "GET", "/api/v1//me", tok)
		if w.Code != http.StatusNotFound || problemCode(w.Body.Bytes()) != "not-found" || w.Header().Get("Location") != "" {
			t.Errorf("a path that is not clean: %d %v", w.Code, w.Header())
		}
	}
}
