// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
)

func auditKinds(p Page[AuditView]) string {
	var out []string
	for _, e := range p.Items {
		out = append(out, e.Kind)
	}
	return strings.Join(out, ",")
}

// The audit log of newAccountsTest: alice, Bob, and carol created, the machine token, then the personal token.
const accountsAudit = "token.create,token.create,user.create,user.create,user.create"

func TestListAudit(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	alice := "user:" + strconv.FormatInt(x.admin.ID, 10)
	for raw, want := range map[string]string{
		"":                                       accountsAudit,
		"kind=user.create":                       "user.create,user.create,user.create",
		"actor=" + alice:                         "token.create",
		"actor=local:root&kind=token.create":     "token.create",
		"address=192.0.2.1":                      "token.create",
		"since=2000-01-01T00:00:00Z":             accountsAudit,
		"until=2000-01-01T00:00:00Z":             "",
		"code=ok&mirror=npm&package=a&version=1": "",
	} {
		p, err := x.api.ListAudit(ctx, x.who, query(t, raw, AuditListParams))
		if err != nil || auditKinds(p) != want {
			t.Errorf("%q: %s, %v", raw, auditKinds(p), err)
		}
	}
	p, err := x.api.ListAudit(ctx, x.who, query(t, "kind=token.create", AuditListParams))
	if err != nil || p.Items[0].ActorName != "alice" || p.Items[1].ActorName != "" || len(p.Items[0].Hash) != 64 {
		t.Errorf("actor names: %+v, %v", p.Items, err)
	}
	var seen []string
	cursor := ""
	for range 5 {
		raw := "limit=2"
		if cursor != "" {
			raw += "&cursor=" + cursor
		}
		p, err := x.api.ListAudit(ctx, x.who, query(t, raw, AuditListParams))
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, auditKinds(p))
		if cursor = p.Next; cursor == "" {
			break
		}
	}
	if strings.Join(seen, ",") != accountsAudit {
		t.Errorf("pages: %v", seen)
	}
}

func TestListAuditRefuses(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	for _, raw := range []string{"kind=made.up", "code=A", "mirror=-x", "actor=nobody", "address=x",
		"address=fe80::1%25eth0", "since=2026-01-02T00:00:00Z&until=2026-01-01T00:00:00Z", "since=x", "until=x",
		"version=" + strings.Repeat("v", 257), "limit=0", "kind=" + strings.Repeat("k", 65),
		"actor=" + strings.Repeat("a", 301), "address=" + strings.Repeat("1", 46), "version=1.*",
		"cursor=" + encodeCursor([8]byte{}, "", "1")} {
		if _, err := x.api.ListAudit(ctx, x.who, query(t, raw, AuditListParams)); codeOf(err) != ProblemInvalidRequest {
			t.Errorf("%.40q: %v", raw, err)
		}
	}
	// A cursor of this list whose id is not a number is refused like any other cursor that ListAudit did not write.
	f, binding, err := auditFilter(query(t, "", AuditListParams))
	if err != nil || f.Kind != "" {
		t.Fatal(err)
	}
	var b PageRequest
	q := query(t, "", nil)
	if b, err = q.Page(MaxPageSize, binding); err != nil {
		t.Fatal(err)
	}
	bad := encodeCursor(b.binding, "", "x")
	if _, err := x.api.ListAudit(ctx, x.who, query(t, "cursor="+bad, AuditListParams)); codeOf(err) != ProblemInvalidRequest {
		t.Errorf("a cursor with a bad id: %v", err)
	}
}

func TestAuditEntry(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	e, err := x.api.AuditEntry(ctx, x.who, "node-1", "1")
	if err != nil || e.Seq != 1 || e.Kind != "user.create" || e.Actor != "local:root" || e.Prev != strings.Repeat("0", 64) {
		t.Errorf("%+v, %v", e, err)
	}
	for _, c := range []struct{ node, seq, want string }{
		{"Node", "1", ProblemInvalidRequest}, {"node-1", "0", ProblemInvalidRequest},
		{"node-1", "01", ProblemInvalidRequest}, {"node-1", "99", ProblemNotFound},
	} {
		if _, err := x.api.AuditEntry(ctx, x.who, c.node, c.seq); codeOf(err) != c.want {
			t.Errorf("%s/%s: %v", c.node, c.seq, err)
		}
	}
}

func TestAuditReadsRefuse(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	q := query(t, "", AuditListParams)
	wrong := x.wrongScope(t)
	if _, err := x.api.ListAudit(ctx, wrong, q); !refusedFor(err, "audit.read") {
		t.Errorf("ListAudit with status.read only: %v", err)
	}
	if _, err := x.api.AuditEntry(ctx, wrong, "node-1", "1"); !refusedFor(err, "audit.read") {
		t.Errorf("AuditEntry with status.read only: %v", err)
	}
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.ListAudit(ctx, x.who, q); codeOf(err) != ProblemInternal {
		t.Errorf("ListAudit on a closed database: %v", err)
	}
	if _, err := x.api.AuditEntry(ctx, x.who, "node-1", "1"); codeOf(err) != ProblemInternal {
		t.Errorf("AuditEntry on a closed database: %v", err)
	}
}

// TestActorsReadOnlyThePage: the names of the actors of a page are read by the ids on the page, with the owners of
// its tokens, and no other user or token.
func TestActorsReadOnlyThePage(t *testing.T) {
	r := &recordNames{users: map[int64]string{1: "alice", 2: "bob"},
		tokens: map[string]store.TokenName{"t1": {Name: "ci", OwnerID: 2}, "t2": {Name: "box"}}}
	entries := []audit.Entry{{Actor: "user:1"}, {Actor: "token:t1"}, {Actor: "token:t2"}, {Actor: "user:1"},
		{Actor: "token:t1"}, {Actor: "user:x"}, {Actor: "local:root"}}
	n, err := resolveActors(context.Background(), r, entries)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(r.askedTokens) != "[[t1 t2]]" || fmt.Sprint(r.askedUsers) != "[[1 2]]" {
		t.Errorf("asked tokens %v, users %v", r.askedTokens, r.askedUsers)
	}
	if v := n.view(entries[1]); v.ActorName != "ci" || v.ActorOwner != "bob" {
		t.Errorf("token view %+v", v)
	}
	if v := n.view(entries[0]); v.ActorName != "alice" {
		t.Errorf("user view %+v", v)
	}
	for _, fail := range []*bool{&r.failUsers, &r.fail} {
		*fail = true
		if _, err := resolveActors(context.Background(), r, entries); err == nil {
			t.Error("a failed read passed")
		}
	}
}

// verifyBody returns a body function that fills the request with req.
func verifyBody(req AuditVerifyRequest) func(*AuditVerifyRequest) error {
	return func(dst *AuditVerifyRequest) error {
		*dst = req
		return nil
	}
}

// waitJob waits until the chain check id ends.
func waitJob(t *testing.T, x *accountsTest, id string) AuditVerification {
	t.Helper()
	for range 500 {
		v, err := x.api.AuditVerificationOf(context.Background(), x.who, id)
		if err != nil {
			t.Fatal(err)
		}
		if v.State != JobRunning {
			return v
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the chain check does not end")
	return AuditVerification{}
}

func TestVerifyAudit(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	heads, err := x.st.AuditHeads(ctx, 0)
	if err != nil || len(heads) != 1 {
		t.Fatalf("%v %v", heads, err)
	}
	head := AuditHeadText{Record: "head", Node: heads[0].Node, Seq: heads[0].Seq,
		SHA256: hex.EncodeToString(heads[0].Sum[:])}
	v, err := x.api.VerifyAudit(ctx, x.who, verifyBody(AuditVerifyRequest{Heads: []AuditHeadText{head}}))
	if err != nil || v.ID == "" || v.Node != "node-1" || v.StartedBy != "token:"+x.who.TokenID() {
		t.Fatalf("%+v %v", v, err)
	}
	done := waitJob(t, x, v.ID)
	if done.State != JobDone || done.Report == nil || done.Report.Break != nil || done.Checked < 1 ||
		done.Checked != done.Report.Checked {
		t.Errorf("done: %+v %+v", done, done.Report)
	}
}

// TestVerifyAuditFindsARemovedEntry: a head past the end of the chain shows entries that were removed, and the
// check writes no entry of the audit log.
func TestVerifyAuditFindsARemovedEntry(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	heads, err := x.st.AuditHeads(ctx, 0)
	if err != nil || len(heads) != 1 {
		t.Fatalf("%v %v", heads, err)
	}
	head := AuditHeadText{Record: "head", Node: heads[0].Node, Seq: heads[0].Seq + 5,
		SHA256: hex.EncodeToString(heads[0].Sum[:])}
	v, err := x.api.VerifyAudit(ctx, x.who, verifyBody(AuditVerifyRequest{Since: "2000-01-01T00:00:00Z",
		Heads: []AuditHeadText{head}}))
	if err != nil {
		t.Fatal(err)
	}
	if done := waitJob(t, x, v.ID); done.Report == nil || done.Report.Break == nil || done.Report.Break.ID != 0 {
		t.Errorf("a removed entry: %+v", done.Report)
	}
	after, err := x.st.AuditHeads(ctx, 0)
	if err != nil || after[0].Seq != heads[0].Seq {
		t.Errorf("the check wrote to the audit log: %v %v", after, err)
	}
}

func TestVerifyAuditRefuses(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	good := AuditHeadText{Record: "head", Node: "node-1", Seq: 1, SHA256: strings.Repeat("a", 64)}
	for name, c := range map[string]struct {
		req   AuditVerifyRequest
		field string
	}{
		"since":          {AuditVerifyRequest{Since: "yesterday"}, "/since"},
		"until":          {AuditVerifyRequest{Until: "2026-12-18T14:05:00+01:00"}, "/until"},
		"since after":    {AuditVerifyRequest{Since: "2026-12-19T00:00:00Z", Until: "2026-12-18T00:00:00Z"}, ""},
		"record":         {AuditVerifyRequest{Heads: []AuditHeadText{{Record: "entry", Node: "n", Seq: 1, SHA256: good.SHA256}}}, "/heads/0"},
		"node":           {AuditVerifyRequest{Heads: []AuditHeadText{good, {Record: "head", Node: "N", Seq: 1, SHA256: good.SHA256}}}, "/heads/1"},
		"seq":            {AuditVerifyRequest{Heads: []AuditHeadText{{Record: "head", Node: "n", SHA256: good.SHA256}}}, "/heads/0"},
		"hash":           {AuditVerifyRequest{Heads: []AuditHeadText{{Record: "head", Node: "n", Seq: 1, SHA256: strings.Repeat("A", 64)}}}, "/heads/0"},
		"too many heads": {AuditVerifyRequest{Heads: make([]AuditHeadText, maxHeads+1)}, "/heads"},
	} {
		_, err := x.api.VerifyAudit(ctx, x.who, verifyBody(c.req))
		var p *Problem
		if !errors.As(err, &p) || p.Code != ProblemInvalidRequest {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if c.field != "" && (len(p.Errors) != 1 || p.Errors[0].Pointer != c.field) {
			t.Errorf("%s: %+v", name, p.Errors)
		}
	}
	// The body is read only after the scope passed.
	read := false
	body := func(*AuditVerifyRequest) error { read = true; return errors.New("body") }
	if _, err := x.api.VerifyAudit(ctx, x.wrongScope(t), body); !refusedFor(err, "audit.read") || read {
		t.Errorf("without the scope: %v, body read %v", err, read)
	}
	if _, err := x.api.VerifyAudit(ctx, x.who, body); err == nil || err.Error() != "body" {
		t.Errorf("a body that fails: %v", err)
	}
	if _, err := x.api.AuditVerificationOf(ctx, x.wrongScope(t), "ABC"); !refusedFor(err, "audit.read") {
		t.Errorf("getAuditVerification without the scope: %v", err)
	}
	for id, want := range map[string]string{"x/y": ProblemInvalidRequest, "": ProblemInvalidRequest,
		"NOSUCHJOB": ProblemNotFound} {
		if _, err := x.api.AuditVerificationOf(ctx, x.who, id); codeOf(err) != want {
			t.Errorf("%q: %v", id, err)
		}
	}
}

// TestVerifyAuditOneAtATime: a second check while one runs gets job-running with the path of the running one, and
// a job of another kind is not a chain check.
func TestVerifyAuditOneAtATime(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	release := make(chan struct{})
	running, err := x.api.jobs.start(jobAuditVerify, "token:x", time.Hour, AuditVerificationPath,
		func(context.Context, *atomic.Int64) (any, error) { <-release; return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	_, err = x.api.VerifyAudit(ctx, x.who, verifyBody(AuditVerifyRequest{}))
	var p *Problem
	if !errors.As(err, &p) || p.Code != ProblemJobRunning || p.Existing != AuditVerificationPath(running.ID) {
		t.Errorf("a second check: %v", err)
	}
	close(release)
	other, err := x.api.jobs.start("export", "token:x", time.Hour, AuditVerificationPath,
		func(context.Context, *atomic.Int64) (any, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.AuditVerificationOf(ctx, x.who, other.ID); codeOf(err) != ProblemNotFound {
		t.Errorf("a job of another kind: %v", err)
	}
}

// TestVerifyAuditOnAClosedDatabase: the range check fails with internal before a job starts, and the job itself
// fails when the database cannot be read.
func TestVerifyAuditOnAClosedDatabase(t *testing.T) {
	x := newAccountsTest(t)
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.VerifyAudit(context.Background(), x.who, verifyBody(AuditVerifyRequest{})); codeOf(err) != ProblemInternal {
		t.Errorf("%v", err)
	}
	var logged bytes.Buffer
	x.api.logger = slog.New(slog.NewTextHandler(&logged, nil))
	if _, err := x.api.runVerify(context.Background(), audit.Filter{}, nil, nil); err == nil {
		t.Error("the job passed on a closed database")
	}
	if !strings.Contains(logged.String(), "cause=\"database read\"") {
		t.Errorf("log: %s", logged.String())
	}
}

// TestVerifyAuditEnds: a check past its time limit fails with time-limit and logs that, not a database failure; a
// check that a stop of the node ends fails with node-stopping and logs nothing.
func TestVerifyAuditEnds(t *testing.T) {
	x := newAccountsTest(t)
	var logged bytes.Buffer
	x.api.logger = slog.New(slog.NewTextHandler(&logged, nil))
	expired, cancel := context.WithTimeout(context.Background(), -time.Second)
	defer cancel()
	if _, err := x.api.runVerify(expired, audit.Filter{}, nil, nil); err == nil {
		t.Error("an expired check passed")
	}
	if !strings.Contains(logged.String(), "time limit") || strings.Contains(logged.String(), "database read") {
		t.Errorf("log after the time limit: %s", logged.String())
	}
	logged.Reset()
	if err := x.api.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.runVerify(x.api.jobs.ctx, audit.Filter{}, nil, nil); err == nil {
		t.Error("a check after the stop passed")
	}
	if logged.Len() != 0 {
		t.Errorf("log after the stop: %s", logged.String())
	}
}

// TestVerifyAuditTimeLimit: a chain check runs with the time limit of the API and shows its reason.
func TestVerifyAuditTimeLimit(t *testing.T) {
	x := newAccountsTest(t)
	// A limit that has passed already: Windows clocks can tick in steps of several milliseconds, so a limit of one
	// nanosecond could still lie ahead when a check of five entries is done.
	x.api.verifyLimit = -time.Second
	v, err := x.api.VerifyAudit(context.Background(), x.who, verifyBody(AuditVerifyRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	x.api.jobs.wg.Wait()
	got, err := x.api.AuditVerificationOf(context.Background(), x.who, v.ID)
	if err != nil || got.State != JobFailed || got.Reason != JobTimeLimit || got.Report != nil {
		t.Errorf("%+v, %v", got, err)
	}
}

// exportAll runs ExportAudit with x and returns the lines, or the error.
func exportAll(t *testing.T, a *API, by auth.Actor, x AuditExport) ([]ExportLine, error) {
	t.Helper()
	var out []ExportLine
	n, err := a.ExportAudit(context.Background(), by, x, func(l ExportLine) error {
		out = append(out, ExportLine{Line: bytes.Clone(l.Line), ActorName: l.ActorName, ActorOwner: l.ActorOwner})
		return nil
	})
	if err == nil && n != len(out)-1 {
		t.Errorf("ExportAudit counted %d entries for %d lines with one head", n, len(out))
	}
	return out, err
}

func TestExportAudit(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	err := x.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		_, err := x.api.log.Append(ctx, w, audit.Event{Time: time.Now(), Kind: audit.PackageServe,
			Actor: audit.Token(x.personal),
			Port:  audit.RepositoryPort, Address: netip.MustParseAddr("192.0.2.9"), Mirror: "npm", Package: "a",
			Version: "1.0.0", File: "a-1.0.0.tgz", Code: "ok"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	root := operator("root")
	for _, c := range []struct {
		name string
		x    AuditExport
		want int
	}{
		{"all", AuditExport{}, 6},
		{"a user and the tokens of the user", AuditExport{User: "alice"}, 2},
		{"pulls", AuditExport{Filter: audit.Filter{Kinds: audit.PullKinds()}}, 1},
		{"a user who did nothing", AuditExport{User: "carol"}, 0},
	} {
		lines, err := exportAll(t, x.api, root, c.x)
		if err != nil || len(lines) != c.want+1 || !bytes.Contains(lines[len(lines)-1].Line, []byte(`"head"`)) {
			t.Errorf("%s: %d lines, %v", c.name, len(lines), err)
		}
	}
	lines, _ := exportAll(t, x.api, root, AuditExport{User: "alice"})
	if l := lines[1]; l.ActorName != "laptop" || l.ActorOwner != "alice" || lines[0].ActorName != "alice" {
		t.Errorf("names: %+v", lines)
	}
}

func TestExportAuditRefuses(t *testing.T) {
	x := newAccountsTest(t)
	for _, c := range []struct {
		name string
		by   auth.Actor
		x    AuditExport
		want string
	}{
		{"no audit.read", x.wrongScope(t).actor, AuditExport{}, ProblemForbidden},
		{"unknown user", operator("root"), AuditExport{User: "nobody"}, ProblemInvalidRequest},
		{"a version pattern", operator("root"), AuditExport{Filter: audit.Filter{Version: "1.*"}},
			ProblemInvalidRequest},
	} {
		if _, err := exportAll(t, x.api, c.by, c.x); codeOf(err) != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
	stop := errors.New("the client left")
	if _, err := x.api.ExportAudit(context.Background(), operator("root"), AuditExport{}, func(ExportLine) error {
		return stop
	}); !errors.Is(err, stop) {
		t.Errorf("an error of emit: %v", err)
	}
	// A small cache is cleared and read again; a name read that fails after the first line ends the export.
	old := maxNameCache
	maxNameCache = 1
	t.Cleanup(func() { maxNameCache = old })
	if _, err := exportAll(t, x.api, operator("root"), AuditExport{}); err != nil {
		t.Errorf("with a cache of one name: %v", err)
	}
	if _, err := x.api.ExportAudit(context.Background(), operator("root"), AuditExport{}, func(ExportLine) error {
		return x.st.Close()
	}); codeOf(err) != ProblemInternal {
		t.Errorf("names on a closed database: %v", err)
	}
	for _, u := range []string{"", "alice"} {
		if _, err := exportAll(t, x.api, operator("root"), AuditExport{User: u}); codeOf(err) != ProblemInternal {
			t.Errorf("user %q on a closed database: %v", u, err)
		}
	}
}

// TestExportAuditSeams: a failed read of the tokens, a user with more tokens than a filter takes, and an export over
// the limit each end the export with their problem.
func TestExportAuditSeams(t *testing.T) {
	x := newAccountsTest(t)
	oldTokens, oldExport, oldMax := readTokens, exportLog, maxUserActors
	t.Cleanup(func() { readTokens, exportLog, maxUserActors = oldTokens, oldExport, oldMax })
	readTokens = func(*store.Store, context.Context) ([]store.Token, error) { return nil, errors.New("disk") }
	if _, err := exportAll(t, x.api, operator("root"), AuditExport{User: "alice"}); codeOf(err) != ProblemInternal {
		t.Errorf("a failed read of the tokens: %v", err)
	}
	readTokens, maxUserActors = oldTokens, 1
	_, err := exportAll(t, x.api, operator("root"), AuditExport{User: "alice"})
	if codeOf(err) != ProblemInvalidRequest || !strings.Contains(err.Error(), "more than 0 tokens") {
		t.Errorf("a user with too many tokens: %v", err)
	}
	maxUserActors = oldMax
	exportLog = func(*audit.Log, context.Context, audit.Filter, io.Writer) (int, error) {
		return 0, fmt.Errorf("%w: more than 3 entries match", audit.ErrExportTooLarge)
	}
	_, err = exportAll(t, x.api, operator("root"), AuditExport{})
	if codeOf(err) != ProblemInvalidRequest || !strings.Contains(err.Error(), "export a shorter time range") {
		t.Errorf("an export over the limit: %v", err)
	}
}
