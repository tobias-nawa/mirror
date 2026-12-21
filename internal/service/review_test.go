// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/archive"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// TestWaiterChecksItsOwnHashes: a request that waits for a download another request started compares the bytes
// with the hash its own metadata states, and blocks them on a difference.
func TestWaiterChecksItsOwnHashes(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "AAAA"}}})
	e.up.mu.Lock()
	e.up.hold, e.up.arrived = make(chan struct{}), make(chan struct{}, 1)
	e.up.mu.Unlock()
	var wg sync.WaitGroup
	var leaderBody, waiterBody string
	var waiterStatus int
	wg.Go(func() { _, leaderBody = e.get("file/demo@1.0/a.tar.gz", goodToken) })
	<-e.up.arrived
	// The upstream now states the hash of other bytes for the same file.
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "BBBB"}}})
	wg.Go(func() { waiterStatus, waiterBody = e.get("file/demo@1.0/a.tar.gz", goodToken) })
	for e.up.count("/doc/demo") < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	close(e.up.hold)
	wg.Wait()
	if leaderBody != "AAAA" {
		t.Errorf("the first request got %q", leaderBody)
	}
	wantStatus(t, waiterStatus, waiterBody, http.StatusForbidden, codeHashMismatch)
	if c := e.up.count("/files/demo/a.tar.gz"); c != 1 {
		t.Errorf("the file was fetched %d times, want 1", c)
	}
}

// TestNewAlgorithmChecked: the upstream states another algorithm than the hash record holds. mirror computes it
// from the cached file and blocks on a difference; an algorithm nobody checked is no match.
func TestNewAlgorithmChecked(t *testing.T) {
	e := newEnv(t, "maven", nil)
	e.publish("g:a", ver{v: "1.0", published: old, files: []upFile{{name: "a.jar", content: "AAAA",
		hashes: []string{algSHA256}}}})
	status, body := e.get("file/g:a@1.0/a.jar", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	e.publish("g:a", ver{v: "1.0", published: old, files: []upFile{{name: "a.jar", content: "AAAA",
		hashes: []string{algSHA512}}}})
	status, body = e.get("file/g:a@1.0/a.jar", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	e.publish("g:a", ver{v: "1.0", published: old, files: []upFile{{name: "a.jar", content: "BBBB",
		hashes: []string{algSHA512}}}})
	status, body = e.get("file/g:a@1.0/a.jar", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeHashMismatch)
	x := e.entries()
	if last := x[len(x)-1]; last.Kind != "package.block" || last.Code != codeHashMismatch {
		t.Errorf("audit entry = %+v", last)
	}
}

// TestQuarantinedNotFetchedAgain: a file in quarantine is refused with quarantined once the feed withdraws the
// report, and fetched again only for a released version.
func TestQuarantinedNotFetchedAgain(t *testing.T) {
	yes := true
	e := newEnv(t, "pypi", func(s *config.Settings) {
		s.Policy.AllowMalwareRelease = &yes
		s.Policy.AllowMalwareReleaseReason, s.Policy.AllowMalwareReleaseOwner = "analysis", "sec"
		s.MalwareReleases = []config.Exemption{{Mirror: "main", Package: "other", Version: "1.0", Owner: "sec",
			Reason: "false report", Expires: testNow.Add(24 * time.Hour)}}
	})
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "a"}}})
	e.publish("other", ver{v: "1.0", published: old, files: []upFile{{name: "b.tar.gz", content: "b"}}})
	for _, path := range []string{"file/demo@1.0/a.tar.gz", "file/other@1.0/b.tar.gz"} {
		status, body := e.get(path, goodToken)
		wantStatus(t, status, body, http.StatusOK, "")
		d, err := blob.DigestFromBytes(sha(body))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.blobs.Quarantine(t.Context(), d); err != nil {
			t.Fatal(err)
		}
	}
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeQuarantined)
	if c := e.up.count("/files/demo/a.tar.gz"); c != 1 {
		t.Errorf("a quarantined file was fetched again: %d fetches", c)
	}
	// A release of the exact version fetches the file again, next to the copy in quarantine.
	e.feed.mu.Lock()
	e.feed.listed["other@1.0"] = true
	e.feed.mu.Unlock()
	status, body = e.get("file/other@1.0/b.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if c := e.up.count("/files/other/b.tar.gz"); c != 2 {
		t.Errorf("a released file was fetched %d times, want 2", c)
	}
}

func sha(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

// TestFactLimits: a document whose facts take too many reads is refused with size-limit.
func TestFactLimits(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.core.lim.MaxFactReads = 3
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "a"}}})
	status, body := e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, ecosystem.CodeSizeLimit)
}

func TestLogErr(t *testing.T) {
	secret := "sig" + "=abc"
	at := "@"
	inner := &url.Error{Op: "Get", URL: "https://user:pw" + at + "files.example/a.tar.gz?" + secret + "#frag",
		Err: errors.New("dial tcp: timeout")}
	got := logErr(fmt.Errorf("fetch: %w", inner))
	if strings.Contains(got, secret) || strings.Contains(got, "pw") || strings.Contains(got, "frag") ||
		!strings.Contains(got, "https://files.example/a.tar.gz") {
		t.Errorf("logErr = %q", got)
	}
	bad := &url.Error{Op: "Get", URL: "http://[::1%zz/?" + secret, Err: errors.New("x")}
	if got := logErr(bad); strings.Contains(got, secret) {
		t.Errorf("logErr of an unparsable URL = %q", got)
	}
	if logErr(nil) != "" || logErr(errors.New("plain")) != "plain" {
		t.Error("logErr of nil or a plain error")
	}
	if got := logErr(errors.New("a\r\nforged line")); got != "aforged line" {
		t.Errorf("logErr kept a line break: %q", got)
	}
	for err, want := range map[error]string{
		context.DeadlineExceeded: "time limit", context.Canceled: "canceled",
		fmt.Errorf("read: %w", auth.ErrUnavailable): "database unavailable", errors.New("x\ny"): "unknown",
	} {
		if got := authFailure(err); got != want {
			t.Errorf("authFailure(%v) = %q, want %q", err, got, want)
		}
	}
}

// storedBlob writes content to the blob store of e and opens it.
func storedBlob(t *testing.T, e *env, content string) (*blob.File, store.HashRecord) {
	t.Helper()
	tmp, err := e.blobs.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := tmp.Fill(strings.NewReader(content), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := tmp.Commit(d); err != nil {
		t.Fatal(err)
	}
	f, err := e.blobs.Open(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	var rec store.HashRecord
	copy(rec.SHA256[:], d.Bytes())
	return f, rec
}

// TestCheckAndSendFailures covers a blob whose stated hash cannot be computed: an archive over a limit, bytes
// that cannot be read, and a record of other bytes.
func TestCheckAndSendFailures(t *testing.T) {
	e := newEnv(t, "go", nil)
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter, now: testNow}
	vf := &versionFacts{v: ecosystem.Version{Package: "example.com/m", Version: "v1.0.0"}}
	ff := &fileFacts{f: ecosystem.File{Path: "example.com/m/@v/v1.0.0.zip",
		Hashes: []ecosystem.Hash{{Algorithm: algH1, Value: "x"}}}}
	d := decision{subject: subject{pkg: "example.com/m", version: "v1.0.0", file: ff.f.Path}}

	f, rec := storedBlob(t, e, "not a zip file")
	if got := r.checkAndSend(t.Context(), vf, ff, rec, f, d); got.Code != codeBlobDamaged {
		t.Errorf("bytes that are no zip: %s", got.Code)
	}
	r.c.lim.Archive = archive.Limits{MaxEntries: 1, MaxEntrySize: 1, MaxTotalSize: 1, MaxInputSize: 1,
		MaxDuration: time.Second}
	f, rec = storedBlob(t, e, "not a zip file")
	if got := r.checkAndSend(t.Context(), vf, ff, rec, f, d); got.Code != ecosystem.CodeSizeLimit {
		t.Errorf("an archive over a limit: %s", got.Code)
	}
	f, rec = storedBlob(t, e, "closed")
	_ = f.Close()
	if got := r.checkAndSend(t.Context(), vf, ff, rec, f, d); got.Code != codeBlobDamaged {
		t.Errorf("a blob that cannot be read: %s", got.Code)
	}
	f, rec = storedBlob(t, e, "other")
	rec.SHA256[0] ^= 1
	if fl, err := r.checkServed(t.Context(), vf, ff, rec, f); err != nil || fl == nil || fl.code != codeHashMismatch {
		t.Errorf("a record of other bytes: %+v, %v", fl, err)
	}
	_ = f.Close()
}

// stubDecider decides by decide and is nothing more than a Decider, so the API falls back for the rest.
type stubDecider struct {
	decide func(version string) (policy.Decision, error)
}

func (d stubDecider) StoredDecision(_ context.Context, _, _, _, version string) (policy.Decision, error) {
	return d.decide(version)
}

func TestDecideAllFallback(t *testing.T) {
	disk := errors.New("disk")
	x := newAPITest(t, true, func(o *APIOptions) {
		o.Decider = stubDecider{func(v string) (policy.Decision, error) {
			switch v {
			case "gone":
				return policy.Decision{}, ErrNotSeen
			case "broken":
				return policy.Decision{}, disk
			}
			return policy.Decision{Action: policy.ActionServe, Code: policy.CodeOK}, nil
		}}
	})
	ctx := context.Background()
	got, err := x.api.DecideAll(ctx, "m", "p", "p", []string{"1", "gone"})
	if err != nil || len(got) != 2 || got[0].Code != policy.CodeOK || got[1].Code != CodeNotSeen ||
		got[1].Action != policy.ActionBlock {
		t.Errorf("DecideAll = %+v, %v", got, err)
	}
	if _, err := x.api.DecideAll(ctx, "m", "p", "p", []string{"1", "broken"}); !errors.Is(err, disk) {
		t.Errorf("a failed decision: %v", err)
	}
	if f, reports, err := x.api.FeedReports(ctx, "m", "p", "1"); err != nil || f.Status != policy.FeedUnknown ||
		reports != nil {
		t.Errorf("FeedReports without a Reporter: %+v %v %v", f, reports, err)
	}
	if x.api.InPrivateNamespace("m", "p") {
		t.Error("a name is private without a PrivateNamer")
	}
	if x.api.NodeID() != "node-1" || x.api.Blobs() != nil {
		t.Errorf("NodeID %q, Blobs %v", x.api.NodeID(), x.api.Blobs())
	}
}

func TestDecisionMessage(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		d    policy.Decision
		want string
	}{
		{policy.Decision{Action: policy.ActionServe, Code: policy.CodeOK}, "served npm package a 1.0.0 (ok)."},
		{policy.Decision{Action: policy.ActionBlock, Code: CodeNotSeen}, "mirror holds no record of npm package a " +
			"1.0.0 (version-not-seen); a client that asks for it starts a fetch."},
		{policy.Decision{Action: policy.ActionBlock, Code: policy.CodeDenyList}, "blocked npm package a 1.0.0 " +
			"(deny-list): an admin put it on the deny list. Use another version, or ask an admin."},
	} {
		if got := DecisionMessage("npm", "a", "1.0.0", now, c.d, now); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.d.Code, got, c.want)
		}
	}
}

// fullDecider is a Decider with every optional part.
type fullDecider struct{ stubDecider }

func (fullDecider) StoredDecisions(context.Context, string, string, string, []string) ([]policy.Decision, error) {
	return []policy.Decision{{Code: policy.CodeExemption}}, nil
}

func (fullDecider) FeedReports(context.Context, string, string, string) (policy.Feed, []string, error) {
	return policy.Feed{Status: policy.FeedListed}, []string{"MAL-1"}, nil
}

func (fullDecider) InPrivateNamespace(_, pkg string) bool { return pkg == "corp" }

func TestAPIAsksTheDecider(t *testing.T) {
	x := newAPITest(t, true, func(o *APIOptions) { o.Decider = fullDecider{} })
	ctx := context.Background()
	if got, err := x.api.DecideAll(ctx, "m", "p", "p", []string{"1"}); err != nil || got[0].Code != policy.CodeExemption {
		t.Errorf("DecideAll = %+v, %v", got, err)
	}
	if f, reports, err := x.api.FeedReports(ctx, "m", "p", "1"); err != nil || f.Status != policy.FeedListed ||
		len(reports) != 1 {
		t.Errorf("FeedReports = %+v %v %v", f, reports, err)
	}
	if !x.api.InPrivateNamespace("m", "corp") || x.api.InPrivateNamespace("m", "open") {
		t.Error("InPrivateNamespace")
	}
}
