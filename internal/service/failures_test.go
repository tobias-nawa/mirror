// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/tobias-nawa/mirror/internal/archive"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

func TestFillFailure(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name string
		ctx  context.Context
		err  error
		code string
	}{
		{"blob limit", context.Background(), fmt.Errorf("fill: %w", blob.ErrTooLarge), ecosystem.CodeSizeLimit},
		{"upstream limit", context.Background(), &upstream.TooLargeError{Limit: 1}, ecosystem.CodeSizeLimit},
		{"canceled", done, errors.New("read: connection reset"), ecosystem.CodeUpstreamUnavailable},
		{"other", context.Background(), errors.New("read: connection reset"), ecosystem.CodeUpstreamUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := r.fillFailure(tt.ctx, tt.err); got.fail == nil || got.fail.code != tt.code {
				t.Errorf("fillFailure = %+v, want %s", got.fail, tt.code)
			}
		})
	}
}

func TestArchiveFailure(t *testing.T) {
	if got := archiveFailure(fmt.Errorf("zip: %w", &archive.LimitError{Limit: "entries"})); got.fail.code !=
		ecosystem.CodeSizeLimit || got.fail.msg != "the archive is over a limit of mirror: entries" {
		t.Errorf("limit: %+v", got.fail)
	}
	if got := archiveFailure(errors.New("not a zip file")); got.fail.code != codeDownloadInvalid {
		t.Errorf("not an archive: %+v", got.fail)
	}
}

func TestFirstDownloadAlg(t *testing.T) {
	f := firstDownloadAlg["go"]
	for path, want := range map[string]string{"m/@v/v1.0.0.zip": algH1, "m/@v/v1.0.0.mod": algH1Mod,
		"m/@v/v1.0.0.info": ""} {
		if got := f(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

func TestHashers(t *testing.T) {
	if _, err := newHashers([]string{algSHA256, "md5"}); err == nil {
		t.Error("an unknown algorithm gives hashers")
	}
	hs, err := newHashers([]string{algSHA256, algSHA1, algH1Mod, algH1})
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("module example.com/m\n")
	d, err := blob.DigestFromBytes(func() []byte { s := sha256.Sum256(content); return s[:] }())
	if err != nil {
		t.Fatal(err)
	}
	_, err = hs.values(context.Background(), bytes.NewReader(content), int64(len(content)), d,
		goFile{module: "example.com/m", version: "v1.0.0"}, archive.Limits{})
	if err == nil {
		t.Error("an h1 hash of bytes that are no zip")
	}
}

func TestRefuseError(t *testing.T) {
	req := ecosystem.Request{}
	if got := refuseError(req, &upstream.TooLargeError{Limit: 1}, ""); got.Code != ecosystem.CodeSizeLimit {
		t.Errorf("too large: %s", got.Code)
	}
	if got := refuseError(req, errors.New("bad path"), ecosystem.CodeNotFound); got.Code != ecosystem.CodeNotFound {
		t.Errorf("fallback: %s", got.Code)
	}
	if got := refuseError(req, errors.New("dial"), ""); got.Code != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("other: %s", got.Code)
	}
}

// logBuffer collects the log lines of a core. A download runs detached from its request, so writes can overlap.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestHashMismatchLogsAtError checks the level of the alert hash-mismatch: it is critical, and a critical alert
// logs at error (docs/concepts/12-alerts-and-metrics.md, Severities).
func TestHashMismatchLogsAtError(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	logs := &logBuffer{}
	e.core.logger = slog.New(slog.NewTextHandler(logs, nil))
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "first"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "second"}}})
	status, body = e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeHashMismatch)
	var found bool
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "alert="+codeHashMismatch) {
			found = true
			if !strings.Contains(line, "level=ERROR") {
				t.Errorf("alert line %q, want level ERROR", line)
			}
		}
	}
	if !found {
		t.Errorf("no alert line in %q", logs.String())
	}
}

func TestEntriesOnABrokenDatabase(t *testing.T) {
	x := newEntriesTest(t)
	ctx := addrCtx("192.0.2.1")
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.create(DenyList, EntryRequest{Type: "npm", Package: "a", Reason: "r"}); codeOf(err) !=
		ProblemInternal {
		t.Errorf("create: %v", err)
	}
	if _, err := x.api.ListEntries(ctx, x.read, DenyList, query(t, "", EntryListParams)); codeOf(err) !=
		ProblemInternal {
		t.Errorf("list: %v", err)
	}
	if _, err := x.api.GetEntry(ctx, x.read, DenyList, "1"); codeOf(err) != ProblemInternal {
		t.Errorf("get: %v", err)
	}
}

func TestAppendReadAudit(t *testing.T) {
	var logs bytes.Buffer
	x := newAPITest(t, true, func(o *APIOptions) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	ctx := addrCtx("192.0.2.1")
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "q", Port: auth.AdminPort,
		Scopes: []auth.Scope{auth.QuarantineRead}})
	for _, port := range []APIPort{AdminAPIPort, UserAPIPort} {
		who, err := x.api.Authenticate(ctx, bearer(port, tok))
		if err != nil {
			t.Fatal(err)
		}
		if err := x.api.AppendReadAudit(ctx, who, audit.Event{Kind: audit.QuarantineDownload,
			Notes: []audit.Note{{Name: "sha256", Value: strings.Repeat("a", 64)}}}); err != nil {
			t.Fatal(err)
		}
		rows, err := x.st.AuditEntries(ctx, store.AuditFilter{}, store.AuditPage{Limit: 1})
		if err != nil || len(rows) != 1 || rows[0].Kind != string(audit.QuarantineDownload) ||
			rows[0].Port != string(port) || rows[0].Address != "192.0.2.1" {
			t.Errorf("%s: %+v, %v", port, rows, err)
		}
	}
	who, _ := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok))
	if err := x.api.AppendReadAudit(ctx, who, audit.Event{Kind: audit.PackageServe}); codeOf(err) !=
		ProblemAuditUnavailable || !strings.Contains(logs.String(), "cannot write its audit log entry") {
		t.Errorf("an entry the log refuses: %v", err)
	}
}

// TestUnknownLengthIsNamed refuses a metadata document and a file whose upstream response the upstream client
// refused for its unknown length (issue #204): the client gets upstream-unavailable with a message that names the
// cause, and the log has a line of its own for the operator, without the text of the error.
func TestUnknownLengthIsNamed(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	var logged bytes.Buffer
	e.core.logger = slog.New(slog.NewTextHandler(&logged, nil))
	m := *e.core.state.Load().mirrors["main"]
	m.doer = doerFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("text from the upstream: %w", upstream.ErrUnknownLength)
	})
	r := &request{c: e.core, m: &m, a: e.adapter, req: ecosystem.Request{Package: "demo"}, now: testNow}
	steps := map[string]func() (code, msg string){
		"metadata": func() (string, string) {
			_, ans, _ := r.fetchMetadata(t.Context())
			return ans.Code, ans.Message
		},
		"file": func() (string, string) {
			vf := &versionFacts{v: ecosystem.Version{Package: "demo", Version: "1.0"}}
			ff := &fileFacts{f: ecosystem.File{Path: "demo-1.0.tar.gz", Source: "files/demo-1.0.tar.gz",
				Hashes: []ecosystem.Hash{{Algorithm: algSHA256, Value: strings.Repeat("0", 64)}}}}
			out := r.download(t.Context(), vf, ff)
			if out.fail == nil {
				return "", ""
			}
			return out.fail.code, out.fail.msg
		},
	}
	for name, step := range steps {
		t.Run(name, func(t *testing.T) {
			logged.Reset()
			if code, msg := step(); code != ecosystem.CodeUpstreamUnavailable || msg != msgUnknownLength {
				t.Errorf("answer %s %q, want %s %q", code, msg, ecosystem.CodeUpstreamUnavailable, msgUnknownLength)
			}
			log := logged.String()
			if strings.Count(log, "\n") != 1 || !strings.Contains(log, `msg="`+msgUnknownLength+`"`) ||
				strings.Contains(log, "text from the upstream") {
				t.Errorf("log %q, want one line %q without the error", log, msgUnknownLength)
			}
		})
	}
}

// faultCtx, as in the tests of internal/store and internal/auth, is a context that ends at the n-th check of Done
// on the goroutine that created it. A sweep over n makes each database step of an operation fail once, which no
// real database does on demand; an operation that reads twice then fails at its second read too. Other goroutines
// see a context that never ends: their timing would make the failing step random.
type faultCtx struct {
	context.Context
	g      uint64
	n      int64
	calls  atomic.Int64
	open   chan struct{}
	closed chan struct{}
}

func newFaultCtx(parent context.Context, n int) *faultCtx {
	c := &faultCtx{Context: parent, g: goroutineID(), n: int64(n), open: make(chan struct{}),
		closed: make(chan struct{})}
	close(c.closed)
	return c
}

func (c *faultCtx) Done() <-chan struct{} {
	if goroutineID() != c.g {
		return c.open
	}
	if c.calls.Add(1) > c.n {
		return c.closed
	}
	return c.open
}

func (c *faultCtx) Err() error {
	if c.calls.Load() > c.n {
		return context.Canceled
	}
	return nil
}

// goroutineID returns the id of the calling goroutine from the first line of its stack, "goroutine 7 [running]:".
func goroutineID() uint64 {
	buf := make([]byte, 64)
	buf = buf[:runtime.Stack(buf, false)]
	buf, _ = bytes.CutPrefix(buf, []byte("goroutine "))
	if i := bytes.IndexByte(buf, ' '); i > 0 {
		buf = buf[:i]
	}
	id, _ := strconv.ParseUint(string(buf), 10, 64)
	return id
}

// sweepAPI runs op with a context that ends at the n-th check, for n = 0, 1, and on, until op succeeds. Every run
// that fails must fail closed with the problem internal: a database read or write that breaks halfway is never an
// answer with part of the data, and never a refusal that blames the caller.
func sweepAPI(t *testing.T, name string, op func(context.Context) error) {
	t.Helper()
	for n := range 500 {
		err := op(newFaultCtx(addrCtx("192.0.2.1"), n))
		if err == nil {
			if n == 0 {
				t.Errorf("%s: succeeded with a context that ended at once", name)
			}
			return
		}
		if codeOf(err) != ProblemInternal {
			t.Fatalf("%s: run %d failed with %v, want the problem %s", name, n, err, ProblemInternal)
		}
	}
	t.Fatalf("%s: never succeeded", name)
}

func TestAccountReadsFailClosed(t *testing.T) {
	x := newAccountsTest(t)
	user := strconv.FormatInt(x.admin.ID, 10)
	for name, op := range map[string]func(context.Context) error{
		"ListUsers": func(ctx context.Context) error {
			_, err := x.api.ListUsers(ctx, x.who, query(t, "", UserListParams))
			return err
		},
		"GetUser": func(ctx context.Context) error { _, err := x.api.GetUser(ctx, x.who, user); return err },
		"ListTokens": func(ctx context.Context) error {
			_, err := x.api.ListTokens(ctx, x.who, query(t, "", TokenListParams))
			return err
		},
		"GetToken": func(ctx context.Context) error { _, err := x.api.GetToken(ctx, x.who, x.personal); return err },
		"ListAudit": func(ctx context.Context) error {
			_, err := x.api.ListAudit(ctx, x.who, query(t, "", AuditListParams))
			return err
		},
		"AuditEntry": func(ctx context.Context) error {
			// The fifth entry is the personal token, which alice created: its actor is read by name.
			_, err := x.api.AuditEntry(ctx, x.who, "node-1", "5")
			return err
		},
	} {
		sweepAPI(t, name, op)
	}
}

// TestEntryChangesFailClosed: a change of a deny entry that fails at any step of its transaction changes nothing
// and writes no audit log entry.
func TestEntryChangesFailClosed(t *testing.T) {
	x := newEntriesTest(t)
	ctx := context.Background()
	before := x.lastKind(t).ID
	req := EntryRequest{Mirror: "npm-main", Package: "axios", Version: "1.14.1", Reason: "r"}
	var created EntryView
	sweepAPI(t, "CreateEntry", func(fctx context.Context) error {
		if rows, err := x.st.PolicyEntries(ctx, DenyList, "", "npm-main"); err != nil || len(rows) != 0 {
			t.Fatalf("a failed create left %d entries, %v", len(rows), err)
		}
		if id := x.lastKind(t).ID; id != before {
			t.Fatalf("a failed create wrote the audit log entry %d", id)
		}
		var err error
		created, err = x.api.CreateEntry(fctx, x.block, DenyList, entryBody(req))
		return err
	})
	after := x.lastKind(t).ID
	sweepAPI(t, "DeleteEntry", func(fctx context.Context) error {
		if _, err := x.api.GetEntry(ctx, x.block, DenyList, created.ID); err != nil {
			t.Fatalf("a failed removal removed the entry: %v", err)
		}
		if id := x.lastKind(t).ID; id != after {
			t.Fatalf("a failed removal wrote the audit log entry %d", id)
		}
		return x.api.DeleteEntry(fctx, x.block, DenyList, created.ID, []string{created.ETag})
	})
	if k := x.lastKind(t).Kind; k != "policy.deny-remove" {
		t.Errorf("the last audit log entry is %s", k)
	}
}

// serveCtx hands a GET of path below the mirror "main" to the core with ctx and returns the outcome, the refusal
// code, and the body of a serve.
func (e *env) serveCtx(ctx context.Context, path string) (ecosystem.Outcome, string, string) {
	e.t.Helper()
	ans := e.core.Serve(ctx, ecosystem.Pull{Mirror: "main", Method: http.MethodGet, Path: path,
		Adapter: e.adapter, Token: ecosystem.NewToken(goodToken)})
	if ans.Body == nil {
		return ans.Outcome, ans.Code, ""
	}
	defer func() { _ = ans.Body.Close() }()
	b, err := io.ReadAll(ans.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return ans.Outcome, ans.Code, string(b)
}

// TestServeFailsClosed: a file request whose database steps fail at any point, on the first download and from the
// cache, is refused with a code that names the failure, never served and never blamed on the package.
func TestServeFailsClosed(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "verified"}}})
	// A blob store whose read ends with the context answers blob-damaged: the open failed, so nothing is served.
	allowed := map[string]bool{codePolicyUnavailable: true, codeAuditUnavailable: true,
		ecosystem.CodeUpstreamUnavailable: true, codeStorageFull: true, codeBlobDamaged: true}
	for _, round := range []struct{ name, path, body string }{
		{"first download", "file/demo@1.0/a.tar.gz", "verified"},
		{"from the cache", "file/demo@1.0/a.tar.gz", "verified"},
		{"version list", "meta/demo", "1.0\n  " + repoURL + "/pypi/main/file/demo@1.0/a.tar.gz\n"},
	} {
		for n := 0; ; n++ {
			if n == 500 {
				t.Fatalf("%s: never served", round.name)
			}
			out, code, body := e.serveCtx(newFaultCtx(addrCtx("127.0.0.1"), n), round.path)
			if out == ecosystem.OutcomeServe {
				if n == 0 || body != round.body {
					t.Errorf("%s: run %d served %q", round.name, n, body)
				}
				break
			}
			if out != ecosystem.OutcomeRefuse || !allowed[code] {
				t.Fatalf("%s: run %d answered %v %q", round.name, n, out, code)
			}
		}
	}
	for _, k := range e.kinds() {
		if strings.HasPrefix(k, "package.block") {
			t.Errorf("a failed step blocked the package: %q", e.kinds())
		}
	}
}

// TestFillFailureDiskFull checks that a full disk while a file is filled is storage-full. blob.DiskFull reads ENOSPC
// on Unix; Windows reports a full disk with its own error codes.
func TestFillFailureDiskFull(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reports a full disk with its own error codes")
	}
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter}
	if got := r.fillFailure(context.Background(), &fs.PathError{Op: "write", Err: syscall.ENOSPC}); got.fail == nil ||
		got.fail.code != codeStorageFull {
		t.Errorf("fillFailure = %+v", got.fail)
	}
}
