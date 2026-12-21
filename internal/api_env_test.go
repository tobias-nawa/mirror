// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/adminapi"
	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/repoapi"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/cache"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/userapi"
)

// adminServer is the url of the admin port in the servers of the schema; an operation that names only it is an
// operation of the admin API.
const adminServer = "https://localhost:4477"

// schemaOp is one operation of api/openapi.yaml.
type schemaOp struct {
	id, method, path string
	tag              string
	adminOnly        bool
	query            []string
	pathParams       []string
	// headers are the header parameters, such as If-Match.
	headers []string
	// security is nil for "security: []", the one public operation; each entry is a list of scopes, and any entry
	// is enough.
	security  [][]string
	responses map[string]any
	auditKind string
	raw       map[string]any
}

// schema is api/openapi.yaml, read by the reader of decision 0066.
type schema struct {
	doc map[string]any
	ops []schemaOp
	v   *validator
}

var (
	schemaOnce sync.Once
	schemaVal  *schema
	schemaErr  error
)

func loadSchema(t testing.TB) *schema {
	t.Helper()
	schemaOnce.Do(func() {
		data, err := os.ReadFile(filepath.Join("..", "api", "openapi.yaml"))
		if err != nil {
			schemaErr = err
			return
		}
		n, err := parseYAML(data)
		if err != nil {
			schemaErr = fmt.Errorf("api/openapi.yaml is not in the YAML subset of decision 0066: %w", err)
			return
		}
		doc := n.value().(map[string]any)
		s := &schema{doc: doc, v: newValidator(doc)}
		schemaErr = s.readOps(n)
		schemaVal = s
	})
	if schemaErr != nil {
		t.Fatal(schemaErr)
	}
	return schemaVal
}

var httpMethods = []string{"get", "post", "put", "patch", "delete"}

// readOps lists the operations in the order of the file.
func (s *schema) readOps(root *yamlNode) error {
	paths := root.m["paths"]
	for _, path := range paths.keys {
		item := s.doc["paths"].(map[string]any)[path].(map[string]any)
		shared, err := s.params(item["parameters"])
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		for _, m := range paths.m[path].keys {
			if m == "parameters" {
				continue
			}
			if !slices.Contains(httpMethods, m) {
				return fmt.Errorf("%s: the key %q is not a method", path, m)
			}
			op, err := s.readOp(path, m, item[m].(map[string]any), shared)
			if err != nil {
				return fmt.Errorf("%s %s: %w", m, path, err)
			}
			s.ops = append(s.ops, op)
		}
	}
	return nil
}

func (s *schema) readOp(path, method string, raw map[string]any, shared []map[string]any) (schemaOp, error) {
	op := schemaOp{method: strings.ToUpper(method), path: path, raw: raw}
	op.id, _ = raw["operationId"].(string)
	if tags, ok := raw["tags"].([]any); ok && len(tags) == 1 {
		op.tag, _ = tags[0].(string)
	}
	if servers, ok := raw["servers"].([]any); ok {
		op.adminOnly = len(servers) == 1 && servers[0].(map[string]any)["url"] == adminServer
	}
	own, err := s.params(raw["parameters"])
	if err != nil {
		return op, err
	}
	for _, p := range append(slices.Clone(shared), own...) {
		switch p["in"] {
		case "query":
			op.query = append(op.query, p["name"].(string))
		case "path":
			op.pathParams = append(op.pathParams, p["name"].(string))
		case "header":
			op.headers = append(op.headers, p["name"].(string))
		}
	}
	sort.Strings(op.query)
	sec, ok := raw["security"].([]any)
	if !ok {
		return op, fmt.Errorf("no security")
	}
	for _, req := range sec {
		for _, scopes := range req.(map[string]any) {
			var list []string
			for _, sc := range scopes.([]any) {
				list = append(list, sc.(string))
			}
			op.security = append(op.security, list)
		}
	}
	op.responses, _ = raw["responses"].(map[string]any)
	op.auditKind, _ = raw["x-mirror-audit-kind"].(string)
	return op, nil
}

// params resolves a list of parameters and their references.
func (s *schema) params(v any) ([]map[string]any, error) {
	list, _ := v.([]any)
	var out []map[string]any
	for _, p := range list {
		m := p.(map[string]any)
		if ref, ok := m["$ref"].(string); ok {
			target, err := s.v.resolve(ref)
			if err != nil {
				return nil, err
			}
			m = target.(map[string]any)
		}
		out = append(out, m)
	}
	return out, nil
}

func (s *schema) op(id string) schemaOp {
	for _, o := range s.ops {
		if o.id == id {
			return o
		}
	}
	return schemaOp{}
}

// apiEnv is a node with a database, its accounts, and the routers of the three ports, built as cmd/mirror builds
// them.
type apiEnv struct {
	st       *store.Store
	blobs    *blob.Store
	accounts *auth.Manager
	api      *service.API
	alerts   *alerts.Alerts
	userRT   []apihttp.Route
	adminRT  []apihttp.Route
	user     http.Handler
	admin    http.Handler
	repo     http.Handler
	repoHits int
	// secrets are values that no answer may hold: token values, hashes of secrets, password hashes.
	secrets []string
	// verifyID is the id of a finished chain check, for the path of getAuditVerification.
	verifyID string
	// reader is a token with every scope a machine token holds; samples counts the sample bodies sent.
	reader  string
	samples int
	// scope is the scope of the token of the next call in TestScopesOfEveryOperation, which picks a sample body
	// of scopedBodies.
	scope string
	// alice is the admin of an environment with a user; she creates the tokens of the tests.
	alice *auth.Person
}

// noCore is the core of the repository port in these tests: a request that reaches it is counted.
type noCore struct{ e *apiEnv }

func (c noCore) Serve(context.Context, repoapi.Request) repoapi.Answer {
	c.e.repoHits++
	return repoapi.Answer{Outcome: repoapi.OutcomeUnauthenticated}
}

func newAPIEnv(t *testing.T, withUser bool) *apiEnv {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "db", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	log, err := audit.New(ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	m, err := auth.NewManager(st, auth.DefaultSettings(), service.AuthAudit(log))
	if err != nil {
		t.Fatal(err)
	}
	bs, err := blob.Open(filepath.Join(dir, "storage"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bs.Close() })
	al, err := alerts.New(alerts.Options{Store: st, Audit: log, Node: "node-1",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	applier := &testApplier{}
	settings := contractSettings()
	ev := cache.NewEvictor(cache.EvictorOptions{Store: st, Blobs: bs, Log: log, Uses: cache.New(st, time.Now),
		Settings: func() *config.Settings { return settings }, Now: time.Now})
	api, err := service.NewAPI(service.APIOptions{Store: st, Accounts: m, Audit: log, Settings: settings,
		Decider: inCooldown{}, Blobs: bs, Evictor: ev, Applier: applier, Ready: func() bool { return true },
		NodeID: "node-1", Version: "1.0.0",
		Alerts: al, CheckUpstream: upstreamAnswers,
		CACertificate: []byte("-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n"),
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	applier.api = api
	t.Cleanup(func() { _ = api.Close(context.Background()) })
	e := &apiEnv{st: st, blobs: bs, accounts: m, api: api, alerts: al}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	e.userRT = userapi.Routes(user.New(api), userapi.Options{Port: user.UserPort, Logger: quiet})
	e.adminRT = adminapi.Routes(admin.New(api), adminapi.Options{Logger: quiet})
	all := append(slices.Clone(e.adminRT),
		userapi.Routes(user.New(api), userapi.Options{Port: user.AdminPort, Logger: quiet})...)
	e.user = withAddr(userapi.Handler(e.userRT, quiet))
	e.admin = withAddr(adminapi.Handler(all, quiet))
	e.repo = repoapi.New(noCore{e}, repoapi.Options{Adapters: nil, Logger: quiet})
	if withUser {
		u, err := m.CreateUser(ctx, operator(), auth.NewUser{Name: "alice", Role: auth.Admin,
			Password: "correct horse battery staple"})
		if err != nil {
			t.Fatal(err)
		}
		e.alice = &auth.Person{ID: u, Name: "alice", Role: auth.Admin}
		e.rememberHashes(t)
	}
	return e
}

// withAddr gives every request the client address 192.0.2.1, as cmd/mirror passes the address of the server on.
func withAddr(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := netip.MustParseAddr("192.0.2.1")
		if v := r.Header.Get("Test-Client"); v != "" {
			addr = netip.MustParseAddr(v)
		}
		next.ServeHTTP(w, r.WithContext(service.WithClientAddress(r.Context(), addr)))
	})
}

// rememberHashes adds every password hash and token hash of the database to the secrets.
func (e *apiEnv) rememberHashes(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	users, err := e.st.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if h := string(u.PasswordHash); h != "" {
			e.secrets = append(e.secrets, h)
		}
	}
	tokens, err := e.st.Tokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range tokens {
		e.secrets = append(e.secrets, fmt.Sprintf("%x", tk.SecretSHA256))
	}
}

// machineScopes are the scopes a machine API token may hold (internal/auth, tokenMayHold).
func machineScopes() []auth.Scope {
	var out []auth.Scope
	for _, s := range auth.Scopes() {
		switch s {
		case auth.Pull, auth.UsersWrite, auth.TokensWrite, auth.AuthWrite, auth.AlertsWrite, auth.ExemptionsApprove,
			auth.PackagesRelease:
			continue
		}
		out = append(out, s)
	}
	return out
}

// token creates an API token with scopes and returns its value. In an environment with a user, alice creates it, so
// that a request for an exemption has a requester. A token with exemptions.approve, a decision of a person, is her
// personal token, and so is one with exemptions.request, which sees every request of hers and not only those it
// made itself; otherwise an operator creates a machine token.
func (e *apiEnv) token(t *testing.T, name string, scopes ...auth.Scope) string {
	t.Helper()
	by, machine := operator(), true
	if e.alice != nil {
		by = auth.PersonActor(*e.alice).From(auth.Origin{Port: auth.AdminPort,
			Address: netip.MustParseAddr("192.0.2.1")})
		machine = !slices.ContainsFunc(scopes, func(s auth.Scope) bool {
			return s == auth.ExemptionsApprove || s == auth.ExemptionsRequest || s == auth.PackagesRelease
		})
	}
	tk, err := e.accounts.CreateToken(context.Background(), by, auth.TokenRequest{
		Kind: auth.APIToken, Name: name, Machine: machine, Scopes: scopes, Port: auth.AdminPort})
	if err != nil {
		t.Fatal(err)
	}
	e.secrets = append(e.secrets, tk.Secret.Reveal())
	e.rememberHashes(t)
	return tk.Secret.Reveal()
}

// pullToken creates a machine pull token.
func (e *apiEnv) pullToken(t *testing.T) string {
	t.Helper()
	tk, err := e.accounts.CreateToken(context.Background(), operator(), auth.TokenRequest{
		Kind: auth.PullToken, Name: "pull", Machine: true})
	if err != nil {
		t.Fatal(err)
	}
	e.secrets = append(e.secrets, tk.Secret.Reveal())
	return tk.Secret.Reveal()
}

// send sends a request to h and returns the answer; headers are pairs of name and value.
func send(h http.Handler, method, target, token string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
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

// samplePath fills the path parameters of an operation with values of their schemas.
func samplePath(path string) string {
	r := strings.NewReplacer("{mirror}", "npm-main", "{id}", "1", "{sha256}", strings.Repeat("a", 64),
		"{node}", "node-1", "{seq}", "1")
	return r.Replace(path)
}

// operator is an operator on the host, as the local socket names one: the account and the process.
func operator() auth.Actor {
	return auth.LocalActor("root").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
}

// target fills the path parameters of a pattern with objects that exist: the first user, the first token, and the
// first entry of the audit log.
func (e *apiEnv) target(t *testing.T, pattern string) string {
	t.Helper()
	if !strings.Contains(pattern, "{") {
		return pattern
	}
	if strings.HasPrefix(pattern, "/api/v1/audit/verifications/") {
		return strings.Replace(pattern, "{id}", e.verificationID(t), 1)
	}
	if pattern == "/api/v1/alerts/{id}" {
		return "/api/v1/alerts/" + e.alertID(t)
	}
	if base, ok := strings.CutSuffix(pattern, "/{id}"); ok && strings.HasSuffix(base, "-entries") {
		return base + "/" + e.entryID(t, base)
	}
	if id := e.settingsTarget(t, pattern); id != "" {
		return strings.Replace(pattern, "{id}", id, 1)
	}
	if target := e.inventoryTarget(t, pattern); target != "" {
		return target
	}
	if name := e.mirrorTarget(t, pattern); name != "" {
		return strings.Replace(pattern, "{mirror}", name, 1)
	}
	if id := e.exemptionTarget(t, pattern); id != "" {
		return strings.Replace(pattern, "{id}", id, 1)
	}
	ctx := context.Background()
	users, err := e.st.Users(ctx)
	if err != nil || len(users) == 0 {
		t.Fatalf("no user: %v", err)
	}
	tokens, err := e.st.Tokens(ctx)
	if err != nil || len(tokens) == 0 {
		t.Fatalf("no token: %v", err)
	}
	return strings.NewReplacer("{id}", idFor(pattern, users[0].ID, tokens[0].ID), "{node}", "node-1",
		"{seq}", "1").Replace(pattern)
}

func idFor(pattern string, user int64, token string) string {
	if strings.HasPrefix(pattern, "/api/v1/users/") {
		return strconv.FormatInt(user, 10)
	}
	return token
}
