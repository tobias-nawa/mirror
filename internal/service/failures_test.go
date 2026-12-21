// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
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
