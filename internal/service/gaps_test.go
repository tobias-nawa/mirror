// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

func TestBlockedWithoutDecision(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.mirrors["main"], a: e.adapter}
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
	r := &request{c: e.core, m: e.core.mirrors["main"], a: e.adapter}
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
	m, err := auth.NewManager(st, auth.DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	pull := issue(t, m, auth.TokenRequest{Kind: auth.PullToken, Name: "ci"})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = NewTokens(m).Authenticate(context.Background(), pull)
	if err == nil || errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Authenticate without a database: %v, want an error that is not unauthenticated", err)
	}
}

// TestAuditRefused gives the audit log events it refuses, which have no package: a block, a serve, and a first
// download then answer audit-unavailable and send nothing.
func TestAuditRefused(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.mirrors["main"], a: e.adapter, now: time.Now()}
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
