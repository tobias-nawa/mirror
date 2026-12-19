// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
)

const pullWithoutToken = `pull_without_token = true
pull_without_token_reason = "build machines in the lab have no token"
pull_without_token_owner = "bob"
`

// auditEntries returns the entries of kind in the audit log of the running mirror, the newest first.
func auditEntries(t *testing.T, r *running, kind audit.Kind) []audit.Entry {
	t.Helper()
	log, err := audit.New(context.Background(), r.n.st, r.n.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	page, err := log.Query(context.Background(), audit.Filter{Kind: kind}, audit.Cursor{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return page.Entries
}

func TestServePullsWithoutToken(t *testing.T) {
	root := t.TempDir()
	up := newFakeRegistry(t)
	r := startServe(t, testConfig(t, root, pullWithoutToken), up)

	r.want(r.url("repository", "/npm/npmjs/demo"), "", http.StatusOK, `"1.0.0"`)
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), "", http.StatusOK, "tgz demo 1.0.0")

	served := auditEntries(t, r, audit.PackageFirstDownload)
	if len(served) != 1 {
		t.Fatalf("first-download entries = %d, want 1", len(served))
	}
	addr, err := netip.ParseAddr(served[0].Address)
	if err != nil || !addr.IsLoopback() {
		t.Errorf("the entry names the address %q, want the loopback address of the client", served[0].Address)
	}
	if want := audit.Client(addr).String(); served[0].Actor != want {
		t.Errorf("actor = %q, want %q", served[0].Actor, want)
	}

	starts := auditEntries(t, r, audit.ConfigStart)
	if len(starts) != 1 {
		t.Fatalf("config.start entries = %d, want 1", len(starts))
	}
	s := starts[0]
	details := string(s.Details)
	if s.Mirror != "npmjs" || s.Actor != audit.System.String() || s.Reason != "build machines in the lab have no token" ||
		!strings.Contains(details, `"pull_without_token"`) || !strings.Contains(details, `"bob"`) {
		t.Errorf("config.start entry = %+v, details %s", s, details)
	}
}

func TestServeWritesTheOpenerAtEveryStart(t *testing.T) {
	root := t.TempDir()
	up := newFakeRegistry(t)
	path := testConfig(t, root, pullWithoutToken)
	r := startServe(t, path, up)
	r.stop()
	r = startServe(t, path, up)
	if got := len(auditEntries(t, r, audit.ConfigStart)); got != 2 {
		t.Errorf("config.start entries after two starts = %d, want 2", got)
	}
}

func TestServeWritesNoOpenerWithoutTheSetting(t *testing.T) {
	r := startServe(t, testConfig(t, t.TempDir(), ""), newFakeRegistry(t))
	if got := auditEntries(t, r, audit.ConfigStart); len(got) != 0 {
		t.Errorf("config.start entries = %+v, want none", got)
	}
}

func TestOpenCoreRefusesAnOpenerItCannotRecord(t *testing.T) {
	n := openNode(t)
	// A reason with the form of a token cannot enter the audit log, so the start stops.
	n.settings.Mirrors["npmjs"] = &config.Mirror{Type: "npm", Upstream: "https://registry.example/",
		PullWithoutToken: true, PullWithoutTokenReason: "mirror_" + "pull_x", PullWithoutTokenOwner: "bob"}
	err := n.openCore(startOptions{feed: notListed{}})
	if err == nil || !strings.Contains(err.Error(), "mirrors.npmjs.pull_without_token") {
		t.Errorf("openCore = %v, want the error of the opener", err)
	}
}
