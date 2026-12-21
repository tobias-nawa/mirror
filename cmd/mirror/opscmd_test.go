// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"text/tabwriter"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/store"
)

// raiseAlerts raises an alert of an event and an alert of a measured state on the running mirror of h and returns
// their ids by kind.
func (h *hostTest) raiseAlerts(events ...alerts.Event) map[string]string {
	h.t.Helper()
	ctx := context.Background()
	for _, ev := range events {
		if err := h.r.n.alerts.Raise(ctx, ev); err != nil {
			h.t.Fatal(err)
		}
	}
	all, _, err := h.r.n.alerts.Active(ctx, 100)
	if err != nil {
		h.t.Fatal(err)
	}
	ids := map[string]string{}
	for _, v := range all {
		ids[v.Kind] = v.ID
	}
	return ids
}

func TestAlertCommands(t *testing.T) {
	h := newHostTest(t)
	ids := h.raiseAlerts(alerts.Event{Kind: "own-approval", Subject: alerts.Subject{Mirror: "npmjs", Type: "npm",
		Package: "demo\x1b[31m", Version: "1.0.0"}},
		alerts.Event{Kind: "feed-update-failed", Subject: alerts.Subject{Type: "npm"}})
	out, _ := h.run(exitOK, "alert", "list", "--json")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var a hostcall.AlertInfo
	if err := json.Unmarshal([]byte(lines[0]), &a); err != nil || len(lines) < 2 || a.ID == "" || a.Message == "" {
		t.Fatalf("list --json: %q, %v", out, err)
	}
	out, _ = h.run(exitOK, "alert", "list")
	if !strings.HasPrefix(out, "id ") || !strings.Contains(out, ids["own-approval"]) ||
		!strings.Contains(out, "version=1.0.0 refused=package") {
		t.Errorf("list:\n%s", out)
	}
	if out, _ := h.run(exitFail, "alert", "ack", ids["feed-update-failed"], "--note", "checked"); out !=
		"not acknowledged "+ids["feed-update-failed"]+": the alert ends when its condition ends and cannot be "+
			"acknowledged\n" {
		t.Errorf("ack of a measured alert: %q", out)
	}
	h.run(exitUsage, "alert", "ack", ids["own-approval"], "--note", "   ")
	if out, _ := h.run(exitOK, "alert", "ack", "--note", "compared the hashes", ids["own-approval"],
		ids["own-approval"]); out !=
		"acknowledged "+ids["own-approval"]+"\n" {
		t.Errorf("ack: %q", out)
	}
	out, _ = h.run(exitFail, "alert", "ack", "--json", "--note", "again", ids["own-approval"])
	var got hostcall.AlertAcked
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Reason != hostcall.AckEnded {
		t.Errorf("ack again --json: %q, %v", out, err)
	}
	entries := auditEntries(t, h.r, audit.AlertAcknowledge)
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Actor, "local:") || entries[0].Reason !=
		"compared the hashes" {
		t.Errorf("alert.acknowledge entries: %+v", entries)
	}
	h.checkAckRefusals()
	h.checkNoSecret()
}

// checkAckRefusals checks the usage errors and the refusals of `mirror alert ack`. A pasted token is refused
// without being repeated.
func (h *hostTest) checkAckRefusals() {
	h.t.Helper()
	h.run(exitUsage, "alert")
	h.run(exitUsage, "alert", "show")
	h.run(exitUsage, "alert", "list", "x")
	h.run(exitOK, "alert", "help")
	h.run(exitUsage, "alert", "ack", "000000000000000000000000")
	h.run(exitUsage, "alert", "ack", "--note", "n")
	if _, errOut := h.run(exitFail, "alert", "ack", "0a", "--note", "n"); !strings.Contains(errOut, "24 digits") {
		h.t.Errorf("ack of a short id: %q", errOut)
	}
	if _, errOut := h.run(exitFail, "alert", "ack", h.secrets[0], "--note", "n"); !strings.Contains(errOut,
		"not repeated") {
		h.t.Errorf("ack of a token: %q", errOut)
	}
	if out, _ := h.run(exitFail, "alert", "ack", "000000000000000000000000", "--note", "n"); !strings.Contains(out,
		"no alert has this id") {
		h.t.Errorf("ack of an unknown id: %q", out)
	}
	if _, errOut := h.run(exitFail, "alert", "ack", "000000000000000000000000", "--note", "a\x07"); !strings.Contains(
		errOut, "--note") {
		h.t.Errorf("ack with a bad note: %q", errOut)
	}
}

// TestAlertOps checks the operations behind the alert commands: the own-action rule for the operator of the host,
// the checks of the caller and the ids, and a database that fails.
func TestAlertOps(t *testing.T) {
	h := newHostTest(t)
	ops := h.r.n.hostOps()
	ctx := context.Background()
	ids := h.raiseAlerts(alerts.Event{Kind: "own-approval", Subject: alerts.Subject{Mirror: "npmjs",
		Package: "demo"}, Cause: audit.Local(localCaller.Name, localCaller.ID)})
	list, cerr := ops.AckAlerts(ctx, localCaller, hostcall.AlertAckArgs{IDs: []string{ids["own-approval"]},
		Note: "checked"})
	if cerr != nil || len(list) != 1 || list[0].Reason != hostcall.AckOwnAction {
		t.Errorf("own action: %+v, %+v", list, cerr)
	}
	stranger := hostcall.Caller{}
	noEmit := func(hostcall.AlertInfo) error { return nil }
	if err := ops.ListAlerts(ctx, stranger, noEmit); err.Code != hostcall.CodeCallerUnknown {
		t.Errorf("list: %+v", err)
	}
	if _, err := ops.AckAlerts(ctx, stranger, hostcall.AlertAckArgs{}); err.Code != hostcall.CodeCallerUnknown {
		t.Errorf("ack: %+v", err)
	}
	many := make([]string, alerts.MaxAcknowledge+1)
	if _, err := ops.AckAlerts(ctx, localCaller, hostcall.AlertAckArgs{IDs: many, Note: "n"}); err.Code !=
		hostcall.CodeInvalid {
		t.Errorf("too many ids: %+v", err)
	}
	if err := ops.ListAlerts(ctx, localCaller, func(hostcall.AlertInfo) error { return context.Canceled }); err ==
		nil || err.Message != "the client left" {
		t.Errorf("a client that left: %+v", err)
	}
	if err := h.r.n.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ops.ListAlerts(ctx, localCaller, noEmit); err == nil || err.Code != hostcall.CodeInternal {
		t.Errorf("list on a closed database: %+v", err)
	}
	if _, err := ops.AckAlerts(ctx, localCaller, hostcall.AlertAckArgs{IDs: []string{ids["own-approval"]},
		Note: "n"}); err == nil || err.Code != hostcall.CodeInternal {
		t.Errorf("ack on a closed database: %+v", err)
	}
}

func TestAckReason(t *testing.T) {
	for err, want := range map[error]string{nil: "", alerts.ErrNotFound: hostcall.AckNotFound,
		alerts.ErrEnded: hostcall.AckEnded, alerts.ErrMeasured: hostcall.AckMeasured,
		alerts.ErrOwnAction: hostcall.AckOwnAction} {
		if got := ackReason(err); got != want {
			t.Errorf("ackReason(%v) = %q, want %q", err, got, want)
		}
	}
	var b strings.Builder
	if err := printAcked(&b, hostcall.AlertAcked{ID: "x", Reason: "newer\x07"}); err != nil ||
		b.String() != "not acknowledged x: newer?\n" {
		t.Errorf("unknown reason: %q", b.String())
	}
}

func TestCacheCommands(t *testing.T) {
	h := newHostTest(t)
	out, _ := h.run(exitOK, "cache", "show")
	if !strings.HasPrefix(out, "mirror ") || !strings.Contains(out, "(all)") ||
		!strings.Contains(out, "50GB, 10% of the disk free") || !strings.Contains(out, "npmjs") {
		t.Errorf("show:\n%s", out)
	}
	out, _ = h.run(exitOK, "cache", "show", "--mirror", "npmjs", "--json")
	var u hostcall.CacheUse
	if err := json.Unmarshal([]byte(out), &u); err != nil || u.Mirror != "npmjs" || u.Mode != "on" {
		t.Errorf("show --mirror --json: %q, %v", out, err)
	}
	h.run(exitFail, "cache", "show", "--mirror", h.secrets[0])
	if _, errOut := h.run(exitFail, "cache", "show", "--mirror", "pypi-gone"); !strings.Contains(errOut,
		"no mirror of the config") || strings.Contains(errOut, "pypi-gone") {
		t.Errorf("show of an unknown mirror: %q", errOut)
	}
	h.run(exitUsage, "cache")
	h.run(exitUsage, "cache", "evict")
	h.run(exitUsage, "cache", "show", "npmjs")
	h.run(exitOK, "cache", "help")
	h.checkNoSecret()
	ops := h.r.n.hostOps()
	if _, err := ops.ShowCache(context.Background(), hostcall.Caller{}, hostcall.CacheShowArgs{}); err == nil ||
		err.Code != hostcall.CodeCallerUnknown {
		t.Errorf("show of an unknown caller: %+v", err)
	}
	if err := h.r.n.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ops.ShowCache(context.Background(), localCaller, hostcall.CacheShowArgs{}); err == nil ||
		err.Code != hostcall.CodeInternal {
		t.Errorf("show on a closed database: %+v", err)
	}
}

// TestCacheItems checks the items of the cache: the mode and the limit of a mirror over the global level, and a
// mirror whose uses outlive its config.
func TestCacheItems(t *testing.T) {
	size, free := config.Size(2e9), config.Percent(10)
	s := &config.Settings{Cache: config.Cache{Mode: "on", MaxSize: &size, MinFreeDisk: &free},
		Mirrors: map[string]*config.Mirror{"pypi": {Cache: config.Cache{Mode: "keep", MaxSize: &size}}, "npmjs": {}}}
	use := store.CacheUse{Blobs: 3, Bytes: 1500, Mirrors: map[string]store.MirrorCacheUse{
		"npmjs": {Blobs: 1, Bytes: 500}, "gone": {Blobs: 2, Bytes: 1000}}}
	got, _ := cacheItems(s, use, "")
	want := []hostcall.CacheUse{{Mode: "on", Blobs: 3, Bytes: 1500, MaxSize: 2e9, MinFreeDisk: 10},
		{Mirror: "gone", Mode: "removed", Blobs: 2, Bytes: 1000}, {Mirror: "npmjs", Mode: "on", Blobs: 1, Bytes: 500},
		{Mirror: "pypi", Mode: "keep", MaxSize: 2e9}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("cacheItems = %+v", got)
	}
	if got, ok := cacheItems(&config.Settings{}, use, "npmjs"); !ok || len(got) != 1 || got[0].MaxSize != 0 ||
		got[0].MinFreeDisk != 0 {
		t.Errorf("cacheItems of one mirror = %+v", got)
	}
	// A mirror that the config lost shows alone as it shows in the full list; a name nobody knows is refused.
	if got, ok := cacheItems(s, use, "gone"); !ok || got[0] != want[1] {
		t.Errorf("cacheItems of a removed mirror = %+v, %v", got, ok)
	}
	if _, ok := cacheItems(s, use, "never"); ok {
		t.Error("cacheItems of an unknown mirror passed")
	}
	for n, want := range map[int64]string{0: "0B", 999: "999B", 1500: "1.5kB", 2e9: "2.0GB", 3e12: "3.0TB"} {
		if got := byteText(n); got != want {
			t.Errorf("byteText(%d) = %q, want %q", n, got, want)
		}
	}
	if row := cacheRow(hostcall.CacheUse{Mirror: "pypi", Mode: "keep", MaxSize: 2e9}); row[4] != "2GB" {
		t.Errorf("cacheRow = %q", row)
	}
}

// block is a package.block entry that a test records.
type block struct {
	mirror, pkg, version, code string
	ago                        time.Duration
}

// recordBlocks appends package.block entries, in their order, at their times back from now.
func (h *hostTest) recordBlocks(blocks ...block) {
	h.t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	err := h.r.n.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		for _, b := range blocks {
			if _, err := h.r.n.audit.Append(ctx, w, audit.Event{Time: now.Add(-b.ago), Kind: audit.PackageBlock,
				Actor: audit.Token(h.tokenID), Port: audit.Port("repository"),
				Address: netip.MustParseAddr("192.0.2.7"), Mirror: b.mirror, Package: b.pkg, Version: b.version,
				Code: b.code}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		h.t.Fatal(err)
	}
}

func TestBlockedCommands(t *testing.T) {
	h := newHostTest(t)
	h.recordBlocks(block{"npmjs", "old", "1.0.0", "cooldown", 10 * 24 * time.Hour},
		block{"npmjs", "demo", "2.0.0", "cooldown", 2 * time.Hour},
		block{"npmjs", "evil", "1.0.0", "malware", time.Hour},
		block{"npmjs", "demo", "2.0.0", "feed-unavailable", time.Minute})
	out, _ := h.run(exitOK, "blocked", "list")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "time ") || !strings.Contains(lines[1], "feed-unavailable") ||
		!strings.Contains(lines[2], "evil") || strings.Contains(out, "old") {
		t.Errorf("list:\n%s", out)
	}
	out, _ = h.run(exitOK, "blocked", "list", "--since", "30d", "--package", "old", "--json")
	var b hostcall.BlockedInfo
	if err := json.Unmarshal([]byte(out), &b); err != nil || b.Package != "old" || b.Code != "cooldown" {
		t.Errorf("list --json: %q, %v", out, err)
	}
	h.run(exitOK, "blocked", "list", "--since", "90d")
	if _, errOut := h.run(exitFail, "blocked", "list", "--since", "91d"); !strings.Contains(errOut, "90 days") {
		t.Errorf("list of 91 days: %q", errOut)
	}
	if _, errOut := h.run(exitFail, "blocked", "list", "--since", "2999-01-01T00:00:00Z"); !strings.Contains(errOut,
		"in the future") {
		t.Errorf("list from the future: %q", errOut)
	}
	h.run(exitFail, "blocked", "list", "--mirror", h.secrets[0])
	h.run(exitUsage, "blocked", "list", "--since", "yesterday")
	h.run(exitUsage, "blocked", "list", "demo")
	h.run(exitUsage, "blocked")
	h.run(exitUsage, "blocked", "show")
	h.run(exitOK, "blocked", "help")
	h.checkNoSecret()
	h.checkBlockedOps()
}

// checkBlockedOps checks the operation behind `mirror blocked list`: the caller, the filter, a client that left, and
// a database that fails.
func (h *hostTest) checkBlockedOps() {
	ops := h.r.n.hostOps()
	ctx := context.Background()
	none := func(hostcall.BlockedInfo) error { return nil }
	if err := ops.ListBlocked(ctx, hostcall.Caller{}, hostcall.BlockedListArgs{}, none); err == nil ||
		err.Code != hostcall.CodeCallerUnknown {
		h.t.Errorf("unknown caller: %+v", err)
	}
	if err := ops.ListBlocked(ctx, localCaller, hostcall.BlockedListArgs{Package: strings.Repeat("p", 5000)},
		none); err == nil || err.Code != hostcall.CodeInvalid {
		h.t.Errorf("long package: %+v", err)
	}
	gone := func(hostcall.BlockedInfo) error { return context.Canceled }
	if err := ops.ListBlocked(ctx, localCaller, hostcall.BlockedListArgs{}, gone); err == nil ||
		err.Message != "the client left" {
		h.t.Errorf("client left: %+v", err)
	}
	if err := h.r.n.st.Close(); err != nil {
		h.t.Fatal(err)
	}
	if err := ops.ListBlocked(ctx, localCaller, hostcall.BlockedListArgs{}, none); err == nil ||
		err.Code != hostcall.CodeInternal {
		h.t.Errorf("closed database: %+v", err)
	}
}

// TestBlockedBounds checks the bound of the versions listed: the repeats of a version do not count, and one more
// version than the bound ends the list with an error after the bound.
func TestBlockedBounds(t *testing.T) {
	h := newHostTest(t)
	blocks := make([]block, 0, maxBlocked+3)
	for i := range maxBlocked + 1 {
		blocks = append(blocks, block{"npmjs", "p", strconv.Itoa(i), "cooldown", time.Hour})
	}
	h.recordBlocks(append(blocks, blocks[0], blocks[1])...)
	var got int
	err := h.r.n.hostOps().ListBlocked(context.Background(), localCaller, hostcall.BlockedListArgs{},
		func(hostcall.BlockedInfo) error { got++; return nil })
	if err == nil || got != maxBlocked || !strings.Contains(err.Message, "more than 10000 versions") {
		t.Errorf("listed %d, %+v", got, err)
	}
}

// TestEndList checks that the lines of a list read before an error are printed, then the error.
func TestEndList(t *testing.T) {
	var out, errOut strings.Builder
	tw := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "id\tkind")
	fmt.Fprintln(tw, "1\tblob-damaged")
	if code := endList(tw, &errOut, exitOK, errors.New("mirror closed the connection")); code != exitFail ||
		!strings.Contains(out.String(), "blob-damaged") || !strings.Contains(errOut.String(), "closed") {
		t.Errorf("endList = %d; stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

// putPackage stores data as the file of an npm version that the mirror npmjs uses, with its hash record.
func putPackage(t *testing.T, n *node, version string, data []byte) (blob.Digest, store.HashRecord) {
	t.Helper()
	ctx := context.Background()
	sum := sha256.Sum256(data)
	want, err := blob.DigestFromBytes(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := n.blobs.Write(bytes.NewReader(data), blob.WriteOptions{MaxSize: 1 << 20, Expect: want})
	if err != nil {
		t.Fatal(err)
	}
	rec := store.HashRecord{HashKey: store.HashKey{Type: "npm", Package: "left-pad", Version: version,
		File: "left-pad-" + version + ".tgz"}, SHA256: sum, Size: int64(len(data)), FirstSeen: time.Now(),
		Source: store.FromUpstream}
	err = errors.Join(n.st.WriteAgreed(ctx, func(a *store.Agreed) error { return a.PutHashRecord(ctx, rec) }),
		n.st.RecordStoredBlob(ctx, store.BlobServe{Mirror: "npmjs", SHA256: d.String(), Size: int64(len(data)),
			At: time.Now()}))
	if err != nil {
		t.Fatal(err)
	}
	return d, rec
}

// TestCacheEvict: the files of a package that a mirror uses go, with a cache.evict entry of the operator; a file
// that is being sent stays and is counted, the hash record stays, and a second call finds nothing.
func TestCacheEvict(t *testing.T) {
	h := newHostTest(t)
	ctx := context.Background()
	n := h.r.n
	_, rec := putPackage(t, n, "1.0.0", []byte("left-pad 1.0.0"))
	held, _ := putPackage(t, n, "2.0.0", []byte("left-pad 2.0.0"))
	f, err := n.blobs.Open(ctx, held)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if out, _ := h.run(exitOK, "cache", "evict", "npmjs", "left-pad"); out != "evicted 1 uses, 14B; 1 files were "+
		"being sent and stay, run the command again\n" {
		t.Errorf("evict: %q", out)
	}
	if _, errOut := h.run(exitFail, "cache", "evict", "npmjs", "left-pad", "1.0.0"); !strings.Contains(errOut,
		"no file") {
		t.Errorf("second evict: %q", errOut)
	}
	if _, errOut := h.run(exitFail, "cache", "evict", "gone", "left-pad"); !strings.Contains(errOut, "no mirror") {
		t.Errorf("evict on an unknown mirror: %q", errOut)
	}
	h.run(exitUsage, "cache", "evict", "npmjs", "a", "b", "c")
	if _, err := n.st.HashRecord(ctx, rec.HashKey); err != nil {
		t.Errorf("hash record: %v", err)
	}
	rows, err := n.st.AuditEntries(ctx, store.AuditFilter{Kind: string(audit.CacheEvict)}, store.AuditPage{Limit: 5})
	if err != nil || len(rows) != 1 || rows[0].Port != string(audit.LocalSocket) || rows[0].Mirror != "npmjs" {
		t.Errorf("entries %+v, %v", rows, err)
	}
}

// TestEvictCacheRefuses: an unknown caller, a missing package, a node without a cache, and a closed database.
func TestEvictCacheRefuses(t *testing.T) {
	h := newHostTest(t)
	ctx := context.Background()
	n := h.r.n
	ops := n.hostOps()
	for name, args := range map[string]hostcall.CacheEvictArgs{
		"no package": {Mirror: "npmjs"}, "caller": {Mirror: "npmjs", Package: "x"},
	} {
		by := localCaller
		if name == "caller" {
			by = hostcall.Caller{}
		}
		if _, err := ops.EvictCache(ctx, by, args); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	ops.evictor = nil
	if _, err := ops.EvictCache(ctx, localCaller, hostcall.CacheEvictArgs{Mirror: "npmjs", Package: "x"}); err == nil {
		t.Error("a node without a cache: no error")
	}
	if err := n.st.Close(); err != nil {
		t.Fatal(err)
	}
	ops.evictor = n.core.Evictor()
	if _, err := ops.EvictCache(ctx, localCaller, hostcall.CacheEvictArgs{Mirror: "npmjs", Package: "x"}); err == nil ||
		err.Code != hostcall.CodeInternal {
		t.Errorf("a closed database: %+v", err)
	}
}
