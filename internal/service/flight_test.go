// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// TestFlightsStopWithoutWaiters: a download whose only waiting request went away stops after the grace time.
func TestFlightsStopWithoutWaiters(t *testing.T) {
	t.Parallel()
	fs := newFlights(Limits{FileTimeout: time.Minute, DownloadGrace: 10 * time.Millisecond, MaxDownloads: 4})
	stopped := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	result := make(chan outcome, 1)
	go func() {
		result <- fs.do(ctx, "k", func(fctx context.Context) outcome {
			close(started)
			<-fctx.Done()
			close(stopped)
			return fail("stopped", "")
		})
	}()
	<-started
	cancel()
	if out := <-result; out.fail.code != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("the canceled request got %+v", out.fail)
	}
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the download runs on without a waiting request")
	}
}

// TestFlightsGraceKeepsDownload: a request that joins within the grace time keeps the download running.
func TestFlightsGraceKeepsDownload(t *testing.T) {
	t.Parallel()
	fs := newFlights(Limits{FileTimeout: time.Minute, DownloadGrace: time.Hour, MaxDownloads: 4})
	release, started := make(chan struct{}), make(chan struct{})
	fn := func(fctx context.Context) outcome {
		close(started)
		select {
		case <-release:
			return fail("done", "")
		case <-fctx.Done():
			return fail("stopped", "")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { fs.do(ctx, "k", fn) }()
	<-started
	cancel()
	result := make(chan outcome, 1)
	go func() { result <- fs.do(context.Background(), "k", fn) }()
	time.Sleep(20 * time.Millisecond)
	close(release)
	if out := <-result; out.fail.code != "done" {
		t.Errorf("the second request got %+v", out.fail)
	}
}

// TestFlightsCap: a download beyond MaxDownloads waits for a slot, and fails when its time limit ends first.
func TestFlightsCap(t *testing.T) {
	t.Parallel()
	fs := newFlights(Limits{FileTimeout: 50 * time.Millisecond, DownloadGrace: time.Hour, MaxDownloads: 1})
	release, started := make(chan struct{}), make(chan struct{})
	go fs.do(context.Background(), "a", func(context.Context) outcome {
		close(started)
		<-release
		return outcome{}
	})
	<-started
	var ran atomic.Bool
	out := fs.do(context.Background(), "b", func(context.Context) outcome { ran.Store(true); return outcome{} })
	close(release)
	if ran.Load() || out.fail == nil || out.fail.code != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("a download beyond the cap: ran %v, outcome %+v", ran.Load(), out.fail)
	}
}

// TestLoginFailedAnswers: each cause of a failed login has its own answer, and a cause the web part does not know
// is a failure of mirror, not of the person who logs in.
func TestLoginFailedAnswers(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, false)
	from := auth.Origin{Port: auth.UserPort, Address: netip.MustParseAddr("192.0.2.7")}
	for _, c := range []struct {
		name   string
		err    error
		status int
		code   LoginCode
	}{
		{"unknown role", fmt.Errorf("%w: role root", auth.ErrForbidden), http.StatusForbidden, LoginUnknownRole},
		{"no admin role", auth.ErrNoAdminRole, http.StatusForbidden, LoginNoAdminRole},
		{"unavailable", auth.ErrUnavailable, http.StatusServiceUnavailable, LoginUnavailable},
		{"other", errors.New("session table missing"), http.StatusInternalServerError, LoginUnavailable},
	} {
		rec := httptest.NewRecorder()
		res := e.user.loginFailed(rec, from, c.err)
		if res.Status != c.status || res.Code != c.code || rec.Body.Len() != 0 {
			t.Errorf("%s: %+v %q", c.name, res, rec.Body.String())
		}
	}
}

// TestGoZipThatIsNoZip: the first download of a Go module zip in a private namespace computes its h1 hash from the
// zip. Bytes that are no zip are download-invalid, and neither a hash record nor a blob stays behind.
func TestGoZipThatIsNoZip(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "go", func(s *config.Settings) {
		s.Types["go"] = &config.TypeSettings{PrivateNamespaces: []string{"corp.example/tool"}}
		s.Mirrors["main"].Policy.ServePrivateNamespaces = []string{"corp.example/tool"}
	})
	e.publish("corp.example/tool", ver{v: "v1.0.0", published: old,
		files: []upFile{{name: "v1.0.0.zip", content: "not a zip archive", hashes: []string{"none"}}}})
	path := "file/corp.example/tool@v1.0.0/v1.0.0.zip"
	status, body := e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeDownloadInvalid)
	_, err := e.st.HashRecord(context.Background(), store.HashKey{Type: "go", Package: "corp.example/tool",
		Version: "v1.0.0", File: path})
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("hash record: %v", err)
	}
	if n := countBlobs(t, e.blobDir); n != 0 {
		t.Errorf("%d blobs left in the store", n)
	}
}

// TestReportedBeforeAnyDownload: a version the feed reports before mirror ever fetched it is blocked as malware,
// and its file is never fetched; there is no stored copy to move to quarantine.
func TestReportedBeforeAnyDownload(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "bad"}}})
	e.feed.mu.Lock()
	e.feed.listed["demo@1.0"] = true
	e.feed.mu.Unlock()
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "malware")
	if c := e.up.count("/files/demo/a.tar.gz"); c != 0 {
		t.Errorf("the reported file was fetched %d times", c)
	}
	if n := countBlobs(t, e.blobDir); n != 0 {
		t.Errorf("%d blobs in the store", n)
	}
}

// TestStoredDecisionUnknownFeed: as on a package request, a feed that cannot be read blocks a stored version with
// feed-unavailable.
func TestStoredDecisionUnknownFeed(t *testing.T) {
	t.Parallel()
	x := newRequestTest(t)
	x.file("1.0", "", http.StatusOK)
	x.feed.mu.Lock()
	x.feed.broken = true
	x.feed.mu.Unlock()
	d, err := x.core.StoredDecision(context.Background(), "main", "demo", "demo", "1.0")
	if err != nil || d.Action != policy.ActionBlock || d.Code != policy.CodeFeedUnavailable {
		t.Errorf("decision %+v, %v", d, err)
	}
}

// TestStoredDecisionFailsClosed: a stored decision whose database reads fail at any step is an error, never a
// decision and never "not seen", which would let a request for an exemption pass as a version mirror never saw.
func TestStoredDecisionFailsClosed(t *testing.T) {
	t.Parallel()
	x := newRequestTest(t)
	x.file("1.0", "", http.StatusOK)
	for _, c := range []struct {
		version string
		want    func(policy.Decision, error) bool
	}{
		{"1.0", func(d policy.Decision, err error) bool { return err == nil && d.Action == policy.ActionServe }},
		{"3.0", func(_ policy.Decision, err error) bool { return errors.Is(err, ErrNotSeen) }},
	} {
		for n := 0; ; n++ {
			if n == 500 {
				t.Fatalf("%s: never decided", c.version)
			}
			d, err := x.core.StoredDecision(newFaultCtx(context.Background(), n), "main", "demo", "demo", c.version)
			if c.want(d, err) {
				if n == 0 {
					t.Errorf("%s: decided with a context that ended at once", c.version)
				}
				break
			}
			if err == nil || errors.Is(err, ErrNotSeen) {
				t.Fatalf("%s: run %d: %+v, %v", c.version, n, d, err)
			}
		}
	}
}
