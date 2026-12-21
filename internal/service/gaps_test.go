// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

func TestBlockedWithoutDecision(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter}
	if got := r.blocked(context.Background(), subject{}, policy.Decision{Action: policy.ActionNone}); got.Code !=
		string(policy.CodeNoQuorum) {
		t.Errorf("no decision: %s", got.Code)
	}
	if got := r.blockNewest(context.Background(), nil); got.Code != codePolicyUnavailable {
		t.Errorf("no blocks: %s", got.Code)
	}
	if r.refetch(errors.New("permission denied"), subject{}) {
		t.Error("a blob that cannot be opened for another reason is fetched again")
	}
}

func TestDiffersFromTypeHash(t *testing.T) {
	rec := store.HashRecord{TypeHashAlg: algH1, TypeHash: "h1:a="}
	if !differsFromRecord(ecosystem.File{Hashes: []ecosystem.Hash{{Algorithm: algH1, Value: "h1:b="}}}, rec) {
		t.Error("another h1 hash is no difference")
	}
	if differsFromRecord(ecosystem.File{Hashes: []ecosystem.Hash{{Algorithm: algH1, Value: "h1:a="}}}, rec) {
		t.Error("the same h1 hash is a difference")
	}
	if !differsFromRecord(ecosystem.File{Hashes: []ecosystem.Hash{{Algorithm: algSHA256, Value: "00"}}}, rec) {
		t.Error("another sha256 is no difference")
	}
}

func TestDownloadWithoutHash(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter}
	vf := &versionFacts{v: ecosystem.Version{Package: "demo", Version: "1.0"}}
	if got := r.download(context.Background(), vf, &fileFacts{}); got.fail == nil || got.fail.code != codeHashMissing {
		t.Errorf("download = %+v", got.fail)
	}
}

func TestNoFeed(t *testing.T) {
	if f, err := (noFeed{}).Lookup(context.Background(), "pypi", "demo", "1.0"); err != nil || !f.ReadAt.IsZero() {
		t.Errorf("noFeed = %+v, %v", f, err)
	}
}

func TestReportedTimesBounded(t *testing.T) {
	var rt reportedTimes
	now := time.Now()
	for i := range maxReported + 1 {
		rt.add(store.PublishKey{Type: "pypi", Package: strconv.Itoa(i)}, now)
	}
	if len(rt.m) != 1 {
		t.Errorf("%d times kept, want 1 after the map was full", len(rt.m))
	}
}

// TestStoreUnreadable closes the database under the core: a request it cannot decide is refused, never served. The
// fake adapter answers every refusal but not-found with 403.
func TestStoreUnreadable(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) { delete(s.Types, "pypi") })
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "demo.tar.gz", content: "a"}}})
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"meta/demo", "file/demo@1.0/demo.tar.gz"} {
		status, body := e.get(path, goodToken)
		wantStatus(t, status, body, http.StatusForbidden, codePolicyUnavailable)
	}
}

func TestTokensWithoutDatabase(t *testing.T) {
	st, _, _ := openStores(t)
	m, _ := accounts(t, st)
	pull := issue(t, m, auth.TokenRequest{Kind: auth.PullToken, Name: "ci"})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := NewTokens(m).Authenticate(context.Background(), pull)
	if err == nil || errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Authenticate without a database: %v, want an error that is not unauthenticated", err)
	}
}

// TestAuditRefused gives the audit log events it refuses, which have no package: a block, a serve, and a first
// download then answer audit-unavailable and send nothing.
func TestAuditRefused(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter, now: time.Now()}
	ctx := context.Background()
	block := policy.Decision{Action: policy.ActionBlock, Code: policy.CodeDenyList, Check: 2}
	if got := r.blocked(ctx, subject{}, block); got.Code != codeAuditUnavailable {
		t.Errorf("block: %s", got.Code)
	}
	tmp, err := e.blobs.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := tmp.Fill(strings.NewReader("content"), 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := tmp.Commit(d); err != nil {
		t.Fatal(err)
	}
	f, err := e.blobs.Open(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.send(ctx, f, decision{Decision: policy.Decision{Action: policy.ActionServe}}); got.Code !=
		codeAuditUnavailable || got.Body != nil {
		t.Errorf("serve: %+v", got)
	}
	if got := r.writeRecord(ctx, store.HashRecord{}, &versionFacts{}, &fileFacts{}); got.fail == nil ||
		got.fail.code != codeAuditUnavailable {
		t.Errorf("first download: %+v", got.fail)
	}
}

// grantRow adds an exemption to the database, as the operations of internal/service/exemptions do.
func grantRow(t *testing.T, st *store.Store, e store.Exemption) store.Exemption {
	t.Helper()
	err := st.WriteAgreed(context.Background(), func(a *store.Agreed) error {
		var err error
		e, err = a.AddExemption(context.Background(), e)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// TestExemptionServesUntilItEnds: an exemption of the database lets exactly its version through its cooldown from
// the next request, never another version, never past a deny entry, and not from the moment it ends.
func TestExemptionServesUntilItEnds(t *testing.T) {
	x := newRequestTest(t)
	x.file("2.0", "cooldown-active", http.StatusForbidden)
	ends := testNow.Add(time.Hour)
	grantRow(t, x.st, store.Exemption{Mirror: "main", Type: "pypi", Package: "Demo", Version: "2.0.0",
		Owner: "bob", Reason: "urgent fix", Expires: ends, RequestedBy: "token:t1", ApprovedBy: "user:1",
		ApprovedAt: testNow})
	x.file("2.0", "", http.StatusOK)
	d, err := x.core.StoredDecision(context.Background(), "main", "demo", "2.0")
	if err != nil || d.Action != policy.ActionServe || d.Code != policy.CodeExemption {
		t.Errorf("the stored decision: %+v %v", d, err)
	}
	// Another version is not covered: one mirror never saw has no publish time.
	if d, _ := x.core.StoredDecision(context.Background(), "main", "demo", "2.1"); d.Code !=
		policy.CodePublishTimeMissing {
		t.Errorf("another version: %+v", d)
	}
	deny := x.add(DenyList, EntryRequest{Mirror: "main", Package: "demo", Version: "2.0", Reason: "incident"})
	x.file("2.0", "deny-list", http.StatusForbidden)
	x.remove(DenyList, deny.ID)
	x.file("2.0", "", http.StatusOK)
	x.core.now = func() time.Time { return ends }
	x.file("2.0", "cooldown-active", http.StatusForbidden)
}

// TestStoredDecision decides from what the node stored: the publish times of the versions it fetched.
func TestStoredDecision(t *testing.T) {
	x := newRequestTest(t)
	ctx := context.Background()
	x.file("1.0", "", http.StatusOK)
	x.file("2.0", "cooldown-active", http.StatusForbidden)
	for _, c := range []struct {
		version string
		action  policy.Action
		code    policy.Code
	}{
		{"1.0", policy.ActionServe, policy.CodeOK},
		{"2.0", policy.ActionBlock, policy.CodeCooldownActive},
		{"3.0", policy.ActionBlock, policy.CodePublishTimeMissing},
	} {
		d, err := x.core.StoredDecision(ctx, "main", "demo", c.version)
		if err != nil || d.Action != c.action || d.Code != c.code {
			t.Errorf("%s: %+v %v", c.version, d, err)
		}
	}
	if _, err := x.core.StoredDecision(ctx, "nope", "demo", "1.0"); !errors.Is(err, ErrNoMirror) {
		t.Errorf("no mirror: %v", err)
	}
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.core.StoredDecision(ctx, "main", "demo", "1.0"); err == nil {
		t.Error("a closed database decides")
	}
}

// TestFrame covers the frame that internal/service/exemptions uses: the caller as a person, the decision without a
// Decider, and the audit log entry of a change on the port of the call.
func TestFrame(t *testing.T) {
	x := newRequestTest(t)
	ctx := addrCtx("192.0.2.1")
	if d, err := x.api.Decide(ctx, "main", "demo", "1.0"); err != nil || d.Code != policy.CodePolicyUnavailable {
		t.Errorf("no Decider: %+v %v", d, err)
	}
	if _, _, err := x.api.Person(ctx, APICaller{}); codeOf(err) != ProblemForbidden {
		t.Errorf("an unchecked caller: %v", err)
	}
	// x.who is a machine token that an operator created on the command line: it belongs to no user.
	if _, _, err := x.api.Person(ctx, x.who); codeOf(err) != ProblemForbidden {
		t.Errorf("a token of the command line: %v", err)
	}
	m, _ := accounts(t, x.st)
	alice := auth.PersonActor(auth.Person{ID: 1, Name: "alice", Role: auth.Admin}).From(auth.Origin{
		Port: auth.AdminPort, Address: netip.MustParseAddr("192.0.2.1")})
	for _, machine := range []bool{true, false} {
		tok, err := m.CreateToken(ctx, alice, auth.TokenRequest{Kind: auth.APIToken, Name: "t" +
			strconv.FormatBool(machine), Machine: machine, Scopes: []auth.Scope{auth.ExemptionsRequest},
			Port: auth.AdminPort})
		if err != nil {
			t.Fatal(err)
		}
		who, err := x.api.Authenticate(ctx, bearer(UserAPIPort, tok.Secret.Reveal()))
		if err != nil {
			t.Fatal(err)
		}
		if id, name, err := x.api.Person(ctx, who); err != nil || id != 1 || name != "alice" {
			t.Errorf("machine %v: %d %q %v", machine, id, name, err)
		}
		err = x.api.Change(ctx, func(tx *store.Agreed) error {
			return x.api.AppendAudit(ctx, tx, who, audit.Event{Kind: audit.ExemptionAsk, Mirror: "main",
				Package: "demo", Version: "2.0"})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	rows, err := x.st.AuditEntries(ctx, store.AuditFilter{}, store.AuditPage{Limit: 1})
	if err != nil || len(rows) != 1 || rows[0].Port+" "+rows[0].Kind != "user exemption.ask" {
		t.Errorf("the audit log: %+v %v", rows, err)
	}
}

// TestFrameHelpers covers the accessors and helpers of the frame.
func TestFrameHelpers(t *testing.T) {
	x := newRequestTest(t)
	if x.api.Store() != x.st || x.api.Logger() == nil || x.api.Settings() != x.settings ||
		!x.api.Now().Equal(testNow) {
		t.Error("the accessors")
	}
	if p := Invalid("/a", "b"); p.Code != ProblemInvalidRequest {
		t.Errorf("Invalid: %+v", p)
	}
	if _, err := IfMatch(nil); codeOf(err) != ProblemPreconditionRequired {
		t.Errorf("IfMatch: %v", err)
	}
	if err := x.api.ReadFailed("x", store.ErrNotFound); codeOf(err) != ProblemNotFound {
		t.Errorf("ReadFailed: %v", err)
	}
	ordered := []string{SortKey("a", time.Time{}), SortKey("b", time.Time{}), SortKey("", testNow),
		SortKey("", testNow.Add(time.Second)), SortKeyNumber(2), SortKeyNumber(10)}
	for i := 0; i < len(ordered); i += 2 {
		if ordered[i] >= ordered[i+1] {
			t.Errorf("sort keys %d: %q >= %q", i, ordered[i], ordered[i+1])
		}
	}
	field, desc := SortOf("-expires")
	if got := field + " " + strconv.FormatBool(desc) + " " + strconv.FormatBool(Keep("", "x")) + " " +
		strconv.FormatBool(Keep("a", "b")); got != "expires true true false" {
		t.Errorf("SortOf and Keep: %s", got)
	}
}

// TestFramePage: PageOf sorts and cuts a list as the lists of the core do.
func TestFramePage(t *testing.T) {
	x := newRequestTest(t)
	q, err := ParseQuery("limit=1", "limit")
	if err != nil {
		t.Fatal(err)
	}
	page, err := q.Page(MaxPageSize, "frame")
	if err != nil {
		t.Fatal(err)
	}
	p, err := PageOf(x.api, []Sorted[string]{{Key: "b", ID: "2", Item: "y"}, {Key: "a", ID: "1", Item: "x"}},
		false, page)
	if err != nil || len(p.Items) != 1 || p.Items[0] != "x" || p.Next == "" {
		t.Errorf("PageOf: %+v %v", p, err)
	}
}

// TestFrameWithoutDatabase: the frame decides with the Decider it was given, and a read of a closed database is
// internal.
func TestFrameWithoutDatabase(t *testing.T) {
	x := newRequestTest(t)
	ctx := addrCtx("192.0.2.1")
	x.api.decider = x.core
	if d, err := x.api.Decide(ctx, "main", "demo", "3.0"); err != nil || d.Code != policy.CodePublishTimeMissing {
		t.Errorf("Decide: %+v %v", d, err)
	}
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.api.Person(ctx, x.who); codeOf(err) != ProblemInternal {
		t.Errorf("Person without a database: %v", err)
	}
	if _, err := x.api.UserNames(ctx); codeOf(err) != ProblemInternal {
		t.Errorf("UserNames without a database: %v", err)
	}
}
