// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// incident writes the entries of the incident mockup of docs/screens/audit-log.md, with a served file first.
func incident(t *testing.T, l *Log) {
	t.Helper()
	carol := netip.MustParseAddr("203.0.113.41")
	block := func(i int, actor Actor, addr netip.Addr) Event {
		return Event{Time: start.Add(time.Duration(i) * time.Minute), Kind: PackageBlock, Actor: actor,
			Port: RepositoryPort, Address: addr, Mirror: "npm-main", Package: "axios", Version: "1.14.1",
			Code: "cooldown-active"}
	}
	anon := netip.MustParseAddr("198.51.100.7")
	mustRecord(t, l,
		serve(0),
		block(1, Token("laptop"), carol),
		block(2, Token("laptop"), carol),
		block(3, Token("ci1"), netip.MustParseAddr("203.0.113.20")),
		Event{Time: start.Add(4 * time.Minute), Kind: PolicyDeny, Actor: User(1), Port: AdminPort, Mirror: "npm-main",
			Package: "axios", Version: "1.14.1", Reason: "malicious dependency plain-crypto-js 4.2.1"},
		Event{Time: start.Add(5 * time.Minute), Kind: PackageServe, Actor: Client(anon), Port: RepositoryPort,
			Address: anon, Mirror: "npm-docs", Package: "react", Version: "19.2.3", File: "react-19.2.3.tgz",
			Code: "ok"},
	)
}

func ids(p Page) []int64 {
	out := []int64{}
	for _, e := range p.Entries {
		out = append(out, e.ID)
	}
	return out
}

func TestQueryFilters(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	incident(t, l)
	cases := []struct {
		name string
		f    Filter
		want []int64
	}{
		{"all", Filter{}, []int64{6, 5, 4, 3, 2, 1}},
		{"package and version", Filter{Mirror: "npm-main", Package: "axios", Version: "1.14.1"}, []int64{5, 4, 3, 2}},
		{"kind", Filter{Kind: PackageServe}, []int64{6, 1}},
		{"code", Filter{Code: "cooldown-active"}, []int64{4, 3, 2}},
		{"token", Filter{Actor: Token("laptop")}, []int64{3, 2}},
		{"user", Filter{Actor: User(1)}, []int64{5}},
		{"pull without a token", Filter{Actor: Client(netip.MustParseAddr("198.51.100.7"))}, []int64{6}},
		{"address", Filter{Address: netip.MustParseAddr("::ffff:203.0.113.41")}, []int64{3, 2}},
		{"time", Filter{From: start.Add(time.Minute), To: start.Add(3 * time.Minute)}, []int64{3, 2}},
		{"nothing", Filter{Package: "left-pad"}, []int64{}},
		{"pulls", Filter{Kinds: PullKinds()}, []int64{6, 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := l.Query(context.Background(), c.f, Cursor{}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := ids(p); !reflect.DeepEqual(got, c.want) || p.More {
				t.Errorf("ids %v, more %v; want %v", got, p.More, c.want)
			}
		})
	}
}

// TestLatest reads the newest entry of each version: 2 to 5 are one version of axios.
func TestLatest(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	incident(t, l)
	ctx := context.Background()
	got, err := l.Latest(ctx, Filter{Package: "axios"}, 10)
	if err != nil || len(got) != 1 || got[0].ID != 5 {
		t.Errorf("Latest: %+v, %v", got, err)
	}
	if _, err := l.Latest(ctx, Filter{UserAndTokens: -1}, 10); err == nil {
		t.Error("Latest with a bad filter passed")
	}
	if _, err := l.Latest(ctx, Filter{}, 0); err == nil {
		t.Error("Latest of no entries passed")
	}
}

func TestQueryRefuses(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	cases := []struct {
		name string
		f    Filter
		c    Cursor
		size int
		want string
	}{
		{"version pattern", Filter{Version: "1.14.*"}, Cursor{}, 0, `filter: "1.14.*" is not one exact version`},
		{"version range", Filter{Version: "^1.14.0"}, Cursor{}, 0, "not one exact version"},
		{"From after To", Filter{From: start, To: start.Add(-time.Second)}, Cursor{}, 0, "filter: From is after To"},
		{"unknown kind", Filter{Kind: "package.steal"}, Cursor{}, 0, "not a kind"},
		{"unknown kind in a list", Filter{Kinds: []Kind{PackageServe, "package.steal"}}, Cursor{}, 0, "not a kind"},
		{"negative user", Filter{UserAndTokens: -1}, Cursor{}, 0, "an id starts at 1"},
		{"year 10000", Filter{To: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}, Cursor{}, 0, "years 1 to 9999"},
		{"year 0", Filter{From: time.Date(0, 12, 31, 0, 0, 0, 0, time.UTC)}, Cursor{}, 0, "years 1 to 9999"},
		{"zone", Filter{Address: netip.MustParseAddr("fe80::1%eth0")}, Cursor{}, 0, "zone"},
		{"package with a new line", Filter{Package: "a\nb"}, Cursor{}, 0, "control character"},
		{"two cursors", Filter{}, Cursor{Before: 5, After: 1}, 0, "either Before or After"},
		{"negative cursor", Filter{}, Cursor{Before: -1}, 0, "either Before or After"},
		{"large page", Filter{}, Cursor{}, store.MaxAuditPage + 1, "1 to 1000 entries"},
		{"negative page", Filter{}, Cursor{}, -1, "1 to 1000 entries"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := l.Query(context.Background(), c.f, c.c, c.size)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Query: %v, want %q", err, c.want)
			}
		})
	}
	if _, err := l.Query(context.Background(), Filter{Version: "1.*"}, Cursor{}, 0); !errors.Is(err, ErrFilter) {
		t.Errorf("a filter error does not wrap ErrFilter: %v", err)
	}
}

// TestQueryPagesStayWhileAppending reads every page, older and then newer, while other goroutines append. Each
// entry that existed before the first read is seen once, in order.
func TestQueryPagesStayWhileAppending(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	ctx := context.Background()
	for i := range 25 {
		mustRecord(t, l, serve(i))
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := range 3 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := record(l, serve(100+w*1000+i)); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	first, err := l.Query(ctx, Filter{Kind: PackageServe}, Cursor{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	newest := first.Entries[0].ID
	seen := ids(first)
	for p := first; p.More; {
		oldest := p.Entries[len(p.Entries)-1].ID
		if p, err = l.Query(ctx, Filter{Kind: PackageServe}, Cursor{Before: oldest}, 10); err != nil {
			t.Fatal(err)
		}
		seen = append(seen, ids(p)...)
	}
	close(stop)
	wg.Wait()
	for i, id := range seen {
		if id != newest-int64(i) {
			t.Fatalf("entry %d of the read has id %d, want %d: %v", i, id, newest-int64(i), seen)
		}
	}
	if seen[len(seen)-1] != 1 {
		t.Errorf("the read ended at id %d, not at 1", seen[len(seen)-1])
	}
	// Back to newer pages from the oldest one.
	p, err := l.Query(ctx, Filter{}, Cursor{After: 1}, 3)
	if err != nil || !reflect.DeepEqual(ids(p), []int64{4, 3, 2}) || !p.More {
		t.Errorf("newer page: %v, more %v, %v", ids(p), p.More, err)
	}
}

func TestExport(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	incident(t, l)
	var out bytes.Buffer
	n, err := l.Export(context.Background(), Filter{Package: "axios"}, &out)
	if err != nil || n != 4 {
		t.Fatalf("Export: %d, %v", n, err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("%d lines: %q", len(lines), out.String())
	}
	// The last line is the head of the node: the newest entry, whatever the filter selects.
	checkHeadLine(t, lines[4], "node-1", 6)
	lines = lines[:4]
	fields := []string{"record", "id", "node", "seq", "time", "kind", "actor", "port", "address", "mirror", "package", "version",
		"file", "code", "would_block", "reason", "details", "prev_sha256", "sha256"}
	var prev map[string]any
	for i, line := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if len(m) != len(fields) {
			t.Errorf("line %d has %d fields, want %d: %s", i, len(m), len(fields), line)
		}
		for _, f := range fields {
			if _, ok := m[f]; !ok {
				t.Errorf("line %d has no field %s", i, f)
			}
		}
		if m["id"] != float64(i+2) {
			t.Errorf("line %d has id %v; the export is oldest first", i, m["id"])
		}
		if prev != nil && m["prev_sha256"] != prev["sha256"] {
			t.Errorf("line %d does not name the hash of line %d", i, i-1)
		}
		prev = m
	}
	want := `{"record":"entry","id":5,"node":"node-1","seq":5,"time":"2026-12-18T11:04:00Z","kind":"policy.deny","actor":"user:1",` +
		`"port":"admin","address":"","mirror":"npm-main","package":"axios","version":"1.14.1","file":"","code":"",` +
		`"would_block":"","reason":"malicious dependency plain-crypto-js 4.2.1","details":{},"prev_sha256":"`
	if !strings.HasPrefix(lines[3], want) {
		t.Errorf("line 4:\n%s\nwant it to start with\n%s", lines[3], want)
	}
}

func checkHeadLine(t *testing.T, line, node string, seq int64) {
	t.Helper()
	var head Head
	if err := json.Unmarshal([]byte(line), &head); err != nil || head.Node != node || head.Seq != seq {
		t.Errorf("head line %s: %+v, %v", line, head, err)
	}
}

func TestExportLimit(t *testing.T) {
	l := newLog(t)
	incident(t, l)
	old := exportLimit
	exportLimit = 3
	t.Cleanup(func() { exportLimit = old })
	var out bytes.Buffer
	if _, err := l.Export(context.Background(), Filter{}, &out); !errors.Is(err, ErrExportTooLarge) || out.Len() != 0 {
		t.Fatalf("Export of 6 entries with a limit of 3: %v, wrote %d bytes", err, out.Len())
	}
	if n, err := l.Export(context.Background(), Filter{Code: "cooldown-active"}, &out); err != nil || n != 3 {
		t.Fatalf("Export of 3 entries: %d, %v", n, err)
	}
	if _, err := l.Export(context.Background(), Filter{Version: "1.*"}, &out); !errors.Is(err, ErrFilter) {
		t.Errorf("Export with a bad filter: %v", err)
	}
}

// TestExportInPages exports more entries than one read of the store returns.
func TestExportInPages(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	ctx := context.Background()
	err := l.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		for i := range store.MaxAuditPage*2 + 1 {
			if _, err := l.Append(ctx, w, serve(i)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	n, err := l.Export(ctx, Filter{}, &out)
	if err != nil || n != store.MaxAuditPage*2+1 {
		t.Fatalf("Export: %d, %v", n, err)
	}
	sc := bufio.NewScanner(&out)
	lines := 0
	for sc.Scan() {
		lines++
	}
	if lines != n+1 {
		t.Errorf("%d lines, want %d entries and a head", lines, n)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestExportWriteFails(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	mustRecord(t, l, serve(0))
	if _, err := l.Export(context.Background(), Filter{}, failWriter{}); err == nil ||
		!strings.Contains(err.Error(), "disk full") {
		t.Fatalf("Export: %v", err)
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	incident(t, l)
	r, err := l.Verify(context.Background(), Filter{From: start.Add(time.Minute), To: start.Add(4 * time.Minute),
		Package: "ignored"})
	if err != nil || r.Break != nil || r.Checked != 3 || !r.First.Equal(start.Add(time.Minute)) ||
		!r.Last.Equal(start.Add(3*time.Minute)) {
		t.Errorf("Verify: %+v, %v", r, err)
	}
	if _, err := l.Verify(context.Background(), Filter{From: start, To: start.Add(-time.Second)}); !errors.Is(err,
		ErrFilter) {
		t.Errorf("Verify of a range that ends before it starts: %v", err)
	}
}

func TestReadsOnAClosedStore(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	key := filepath.Join(filepath.Dir(dir), "database.key")
	st := openCopy(t, filepath.Join(dir, "mirror.db"), key)
	l, err := New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := l.Query(ctx, Filter{}, Cursor{}, 0); err == nil {
		t.Error("Query passed")
	}
	if _, err := l.Export(ctx, Filter{}, &bytes.Buffer{}); err == nil {
		t.Error("Export passed")
	}
	if _, err := l.Verify(ctx, Filter{}); err == nil {
		t.Error("Verify passed")
	}
	if _, err := record(l, serve(0)); err == nil {
		t.Error("Append passed")
	}
}

func TestEntry(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	written := mustRecord(t, l, serve(1), serve(2))
	got, err := l.Entry(context.Background(), "node-1", 2)
	if err != nil || !reflect.DeepEqual(got, written[1]) {
		t.Errorf("%+v, %v", got, err)
	}
	if _, err := l.Entry(context.Background(), "node-1", 3); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an entry that is not there: %v", err)
	}
}
