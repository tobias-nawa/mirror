// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service/entries"
	"github.com/tobias-nawa/mirror/internal/store"
)

// noExport is an HTTP client that the tests of the link never use.
type noExport struct{}

func (noExport) Do(*http.Request) (*http.Response, error) {
	return nil, errors.New("no export in this test")
}

func TestFeedLink(t *testing.T) {
	st, _, _ := openStores(t)
	dir := t.TempDir()
	ctx := context.Background()
	read := testNow.Add(-time.Hour)
	if err := st.PutFeedSource(ctx, store.FeedSource{Ecosystem: "npm", ReadAt: read}); err != nil {
		t.Fatal(err)
	}
	err := st.PutFeedRecords(ctx, []store.FeedRecord{{Ecosystem: "npm", ID: "MAL-1", Modified: read,
		Entries: []store.FeedEntry{{Type: "npm", Name: "demo", Data: []byte(`{"versions":["1.0.0"]}`)},
			{Type: "npm", Name: "odd", Data: []byte(`{"failed":true,"unreadable":true}`)},
			{Type: "npm", Name: "bad", Data: []byte(`x`)}}}})
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	f, err := feed.New(ctx, feed.Options{Store: st, Client: noExport{}, Types: []string{"npm"}, MaxAge: 24 * time.Hour,
		Audit: FeedAudit(log, func() time.Time { return testNow }), TempDir: dir,
		Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	link := FeedOf(f)
	cases := []struct {
		typ, pkg, version string
		want              policy.FeedStatus
	}{
		{"npm", "demo", "1.0.0", policy.FeedListed},
		{"npm", "odd", "2.0.0", policy.FeedListed},
		{"npm", "demo", "1.0.1", policy.FeedNotListed},
		{"pypi", "demo", "1.0", policy.FeedUnknown},
	}
	for _, c := range cases {
		got, err := link.Lookup(ctx, c.typ, c.pkg, c.version)
		if err != nil || got.Status != c.want {
			t.Errorf("Lookup(%s %s %s) = %+v, %v; want status %d", c.typ, c.pkg, c.version, got, err, c.want)
		}
	}
	if got, _ := link.Lookup(ctx, "npm", "demo", "1.0.0"); !slices.Equal(got.Reports, []string{"MAL-1"}) {
		t.Errorf("the reports of a listed version: %v", got.Reports)
	}
	if _, err := link.Lookup(ctx, "npm", "bad", "1.0.0"); err == nil {
		t.Error("Lookup of a broken entry gave no error")
	}
	checkReports(t, link.(feedReporter))
	state, ok := link.(interface {
		LastRead(context.Context) (time.Time, error)
	})
	if got, err := state.LastRead(ctx); !ok || err != nil || !got.Equal(read) {
		t.Errorf("LastRead = %v, %v", got, err)
	}
}

// checkReports checks the ids of the records that report a version, and the error of a broken entry.
func checkReports(t *testing.T, r feedReporter) {
	t.Helper()
	ctx := context.Background()
	if f, ids, err := r.reports(ctx, "npm", "demo", "1.0.0"); err != nil || f.Status != policy.FeedListed ||
		len(ids) != 1 || ids[0] != "MAL-1" {
		t.Errorf("reports = %+v %v %v", f, ids, err)
	}
	if _, _, err := r.reports(ctx, "npm", "bad", "1.0.0"); err == nil {
		t.Error("reports of a broken entry gave no error")
	}
}

func TestFeedAudit(t *testing.T) {
	st, _, _ := openStores(t)
	ctx := context.Background()
	log, err := audit.New(ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	a := FeedAudit(log, func() time.Time { return testNow })
	m := store.QuarantineMark{SHA256: [32]byte{1}, Type: "npm", Package: "chalk", Version: "5.6.1",
		Report: "MAL-2025-46969", MarkedAt: testNow}
	err = st.WriteAgreed(ctx, func(ag *store.Agreed) error {
		if _, err := ag.PutQuarantineMark(ctx, m); err != nil {
			return err
		}
		return a.Marked(ctx, ag, m)
	})
	if err != nil {
		t.Fatal(err)
	}
	ok := feed.Result{Type: "npm", Ecosystem: "npm", Start: testNow, Archive: true, Stored: 3,
		Unreadable: []string{"MAL-1"}, Skipped: 1, Removed: []string{"MAL-7"}}
	failed := feed.Result{Type: "pypi", Ecosystem: "PyPI", Start: testNow,
		Err: errors.New("feed: the list of PyPI:\x1b[31m status 500 \u00e9")}
	for _, r := range []feed.Result{ok, failed} {
		if err := st.WriteAgreed(ctx, func(ag *store.Agreed) error { return a.Updated(ctx, ag, r) }); err != nil {
			t.Fatal(err)
		}
	}
	list, err := st.AuditEntries(ctx, store.AuditFilter{}, store.AuditPage{Oldest: true, Limit: 10})
	if err != nil || len(list) != 3 {
		t.Fatalf("audit log = %+v, %v", list, err)
	}
	want := []string{"malware.mark malware", "feed.update ", "feed.update feed-unavailable"}
	for i, e := range list {
		if got := e.Kind + " " + e.Code; got != want[i] {
			t.Errorf("entry %d = %q, want %q", i, got, want[i])
		}
	}
	if d := string(list[1].Details); !strings.Contains(d, `"unreadable_records"`) || !strings.Contains(d, "MAL-1") ||
		!strings.Contains(d, `"skipped"`) || !strings.Contains(d, "MAL-7") {
		t.Errorf("details of the update = %s", d)
	}
	if d := string(list[2].Details); !strings.Contains(d, "PyPI:?[31m status 500 ?") {
		t.Errorf("details of the failed update = %s", d)
	}
}

// longIDs returns n ids of 128 bytes, the longest id the feed stores.
func longIDs(prefix string, n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s-%0*d", prefix, 127-len(prefix), i)
	}
	return ids
}

func TestFeedAuditNamesEveryRecord(t *testing.T) {
	cases := []struct {
		name    string
		r       feed.Result
		entries int
	}{
		{"none", feed.Result{}, 1},
		{"few", feed.Result{Removed: []string{"MAL-1", "MAL-2"}}, 1},
		{"many", feed.Result{Removed: longIDs("MAL", 1000)}, 9},
		{"many after a full first entry", feed.Result{Removed: longIDs("MAL", 300),
			Unreadable: longIDs("BAD", 150), Err: errors.New(strings.Repeat("e", 5000))}, 4},
		{"many unreadable", feed.Result{Unreadable: longIDs("BAD", 500)}, 5},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, _, _ := openStores(t)
			ctx := context.Background()
			log, err := audit.New(ctx, st, "node-1")
			if err != nil {
				t.Fatal(err)
			}
			c.r.Type, c.r.Ecosystem = "npm", "npm"
			a := FeedAudit(log, func() time.Time { return testNow })
			if err := st.WriteAgreed(ctx, func(ag *store.Agreed) error { return a.Updated(ctx, ag, c.r) }); err != nil {
				t.Fatal(err)
			}
			list, err := st.AuditEntries(ctx, store.AuditFilter{}, store.AuditPage{Oldest: true, Limit: 100})
			if err != nil || len(list) != c.entries {
				t.Fatalf("entries = %d, %v; want %d", len(list), err, c.entries)
			}
			named := removedIn(t, list)
			if !slices.Equal(named["removed_records"], c.r.Removed) ||
				!slices.Equal(named["unreadable_records"], c.r.Unreadable) {
				t.Errorf("the entries name %d removed and %d unreadable records, want %d and %d",
					len(named["removed_records"]), len(named["unreadable_records"]), len(c.r.Removed),
					len(c.r.Unreadable))
			}
		})
	}
}

func TestFeedAuditRefusedPartUndoesTheUpdate(t *testing.T) {
	st, _, _ := openStores(t)
	ctx := context.Background()
	log, err := audit.New(ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	// An id in the form of a token cannot enter the audit log, so the second part fails, and the first part is
	// rolled back with it.
	r := feed.Result{Type: "npm", Ecosystem: "npm", Removed: append(longIDs("MAL", 200), "mirror_"+"pull_x")}
	a := FeedAudit(log, func() time.Time { return testNow })
	err = st.WriteAgreed(ctx, func(ag *store.Agreed) error { return a.Updated(ctx, ag, r) })
	if !errors.Is(err, audit.ErrSecret) {
		t.Errorf("Updated = %v, want ErrSecret", err)
	}
	if list, err := st.AuditEntries(ctx, store.AuditFilter{}, store.AuditPage{Limit: 10}); err != nil || len(list) != 0 {
		t.Errorf("entries = %d, %v; want none", len(list), err)
	}
}

// removedIn checks that each entry is a part of one feed.update of npm and returns the removed and the unreadable
// ids they name.
func removedIn(t *testing.T, list []store.AuditEntry) map[string][]string {
	t.Helper()
	named := map[string][]string{}
	for i, e := range list {
		var d struct{ Notes []audit.Note }
		if err := json.Unmarshal(e.Details, &d); err != nil || e.Kind != string(audit.FeedUpdate) {
			t.Fatalf("entry %d: %s %s, %v", i, e.Kind, e.Details, err)
		}
		notes := map[string]string{}
		for _, n := range d.Notes {
			notes[n.Name] = n.Value
		}
		if want := fmt.Sprintf("%d of %d", i+1, len(list)); len(list) > 1 && notes["part"] != want {
			t.Errorf("entry %d: part %q, want %q", i, notes["part"], want)
		}
		if notes["type"] != "npm" || notes["ecosystem"] != "npm" {
			t.Errorf("entry %d does not name the package type: %s", i, e.Details)
		}
		for _, name := range []string{"removed_records", "unreadable_records"} {
			if ids := notes[name]; ids != "" {
				named[name] = append(named[name], strings.Split(ids, " ")...)
			}
		}
	}
	return named
}

func TestPackIDs(t *testing.T) {
	lists := []idNote{{"r", []string{"aaaa", "bbbb"}}, {"u", []string{"cccc"}}, {"e", nil}}
	// Each id costs its bytes and a space, and each note noteOverhead and its name: 24 bytes for these.
	cases := []struct {
		first, next int
		want        string
	}{
		{1000, 1000, "[[{r [aaaa bbbb]} {u [cccc]}]]"},
		{0, 1000, "[[] [{r [aaaa bbbb]} {u [cccc]}]]"},
		{34, 29, "[[{r [aaaa bbbb]}] [{u [cccc]}]]"},
		{29, 29, "[[{r [aaaa]}] [{r [bbbb]}] [{u [cccc]}]]"},
		{-5, 1, "[[] [{r [aaaa]}] [{r [bbbb]}] [{u [cccc]}]]"},
	}
	for _, c := range cases {
		if got := fmt.Sprint(packIDs(lists, c.first, c.next)); got != c.want {
			t.Errorf("packIDs(%d, %d) = %s, want %s", c.first, c.next, got, c.want)
		}
	}
	if got := fmt.Sprint(packIDs(nil, 10, 10)); got != "[[]]" {
		t.Errorf("packIDs of no ids = %s", got)
	}
}

// TestCoreInventory: the Core answers the reads of the inventory from its mirrors, its store, and its feed.
func TestCoreInventory(t *testing.T) {
	x := newRequestTest(t)
	ctx := context.Background()
	x.file("1.0", "", http.StatusOK)
	x.file("2.0", "cooldown-active", http.StatusForbidden)
	key, err := mustRules(t, "pypi").ExactKey("7.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := x.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		return a.PutVersionSight(ctx, store.VersionSight{Type: "pypi", Package: "demo", Version: key,
			FirstSeen: testNow})
	}); err != nil {
		t.Fatal(err)
	}
	got, err := x.core.StoredDecisions(ctx, "main", "demo", "Demo", []string{"1.0", "2.0", "3.0", "7.0", "x y"})
	var codes []string
	for _, d := range got {
		codes = append(codes, string(d.Code))
	}
	if err != nil || strings.Join(codes, " ") != "ok cooldown-active version-not-seen publish-time-missing "+
		"version-not-seen" {
		t.Errorf("StoredDecisions = %v, %v", codes, err)
	}
	checkCoreFeed(t, x)
	if x.core.InPrivateNamespace("nope", "demo") || x.core.InPrivateNamespace("main", "demo") {
		t.Error("InPrivateNamespace without a namespace")
	}
	if seen, _ := x.core.seenOfPackage(ctx, "oci", "a", "a"); seen.exactKey != nil {
		t.Error("a type without rules has versions")
	}
	if _, ok := (packageSeen{}).at("1.0"); ok {
		t.Error("an empty package has a version")
	}
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.core.StoredDecisions(ctx, "main", "demo", "demo", []string{"1.0"}); err == nil {
		t.Error("a closed database decides")
	}
}

// checkCoreFeed checks the decisions and the reports of the Core with a broken feed, a listed version, and an
// unknown mirror.
func checkCoreFeed(t *testing.T, x *requestTest) {
	t.Helper()
	ctx := context.Background()
	x.feed.broken = true
	if got, err := x.core.StoredDecisions(ctx, "main", "demo", "demo", []string{"1.0"}); err != nil ||
		got[0].Code != policy.CodeFeedUnavailable {
		t.Errorf("a broken feed: %+v %v", got, err)
	}
	if _, _, err := x.core.FeedReports(ctx, "main", "demo", "1.0"); err == nil {
		t.Error("FeedReports of a broken feed")
	}
	x.feed.broken = false
	x.feed.listed["demo@1.0"] = true
	if f, reports, err := x.core.FeedReports(ctx, "main", "demo", "1.0"); err != nil ||
		f.Status != policy.FeedListed || reports != nil {
		t.Errorf("FeedReports of a feed without ids: %+v %v %v", f, reports, err)
	}
	for name, call := range map[string]func() error{
		"StoredDecisions": func() error {
			_, err := x.core.StoredDecisions(ctx, "nope", "demo", "demo", nil)
			return err
		},
		"FeedReports": func() error { _, _, err := x.core.FeedReports(ctx, "nope", "demo", "1.0"); return err },
	} {
		if err := call(); !errors.Is(err, ErrNoMirror) {
			t.Errorf("%s of an unknown mirror: %v", name, err)
		}
	}
}

func mustRules(t *testing.T, typ string) entries.Rules {
	t.Helper()
	r, ok := entries.RulesOf(typ)
	if !ok {
		t.Fatalf("no rules for %s", typ)
	}
	return r
}

func TestCorePrivateNamespace(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) {
		s.Types["pypi"] = &config.TypeSettings{PrivateNamespaces: []string{"acme-tool"}}
	})
	if !e.core.InPrivateNamespace("main", "acme-tool") || e.core.InPrivateNamespace("main", "demo") {
		t.Error("InPrivateNamespace")
	}
}

// TestCoreStoredDecisionsNone: no versions asked, none decided.
func TestCoreStoredDecisionsNone(t *testing.T) {
	x := newRequestTest(t)
	ctx := context.Background()
	got, err := x.core.StoredDecisions(ctx, "main", "demo", "demo", nil)
	if err != nil || len(got) != 0 {
		t.Errorf("no versions: %v %v", got, err)
	}
}

// reportingFeed is a Feed that names the records of a version, as feedLink does.
type reportingFeed struct{ fakeFeed }

func (f *reportingFeed) reports(context.Context, string, string, string) (policy.Feed, []string, error) {
	return policy.Feed{Status: policy.FeedListed}, []string{"MAL-2"}, nil
}

func TestCoreFeedReportsNamesRecords(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.core.feed = &reportingFeed{}
	if f, reports, err := e.core.FeedReports(context.Background(), "main", "demo", "1.0"); err != nil ||
		f.Status != policy.FeedListed || len(reports) != 1 || reports[0] != "MAL-2" {
		t.Errorf("FeedReports = %+v %v %v", f, reports, err)
	}
}

// sweepFaults runs op with a context that ends at the n-th check, for n = 0, 1, and on, until op succeeds.
func sweepFaults(t *testing.T, name string, op func(context.Context) error) {
	t.Helper()
	for n := range 2000 {
		if err := op(newFaultCtx(context.Background(), n)); err == nil {
			if n == 0 {
				t.Errorf("%s: succeeded with a context that ended at once", name)
			}
			return
		}
	}
	t.Fatalf("%s: never succeeded", name)
}

// TestFeedAlertFaults fails each database call of the feed.update transaction with its alerts once: an update that
// fails, skips, and keeps an unreadable record, then one that clears them.
func TestFeedAlertFaults(t *testing.T) {
	st, _, _ := openStores(t)
	log, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	al, err := alerts.New(alerts.Options{Store: st, Audit: log, Node: "node-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	a := FeedAuditWithAlerts(log, func() time.Time { return testNow }, al)
	update := func(r feed.Result) func(context.Context) error {
		return func(ctx context.Context) error {
			return st.WriteAgreed(ctx, func(ag *store.Agreed) error { return a.Updated(ctx, ag, r) })
		}
	}
	sweepFaults(t, "failed", update(feed.Result{Type: "npm", Ecosystem: "npm", Err: errors.New("down"), Skipped: 1,
		Unreadable: []string{"MAL-1"}}))
	sweepFaults(t, "cleared", update(feed.Result{Type: "npm", Ecosystem: "npm"}))
	if all, _, err := al.Active(context.Background(), 10); err != nil || len(all) != 1 ||
		all[0].Kind != "feed-record-skipped" {
		t.Errorf("active: %+v, %v", all, err)
	}
}
