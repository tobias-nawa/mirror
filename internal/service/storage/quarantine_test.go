// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package storage

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// quarantineFixture holds evil 1.0.0 in quarantine on this node, a mark of worse 1.0.0 without a copy, and a
// damaged blob of left-pad on this node without a mark.
func quarantineFixture(t *testing.T) (f *fixture, evil, worse, damaged string) {
	f = newFixture(t)
	evil = f.quarantined("evil", []byte("evil bytes"))
	f.cached("npm-main", []byte("evil bytes"), start)
	f.record("evil", "1.0.0", "evil-1.0.0.tgz", []byte("evil bytes"))
	f.mark("worse", []byte("worse bytes"))
	worse = sumOf([]byte("worse bytes"))
	expected := f.cached("pypi-main", []byte("good bytes"), start)
	f.record("left-pad", "1.0.0", "left-pad-1.0.0.tgz", []byte("good bytes"))
	damaged = sumOf([]byte("found bytes"))
	if err := f.st.PutQuarantineFile(f.ctx, store.QuarantineFile{SHA256: damaged, Cause: store.CauseBlobDamaged,
		Expected: expected, MovedAt: start.Add(1)}); err != nil {
		t.Fatal(err)
	}
	return f, evil, worse, damaged
}

func TestListQuarantined(t *testing.T) {
	f, evil, worse, damaged := quarantineFixture(t)
	list := func(raw string) string {
		t.Helper()
		var out []string
		for q := raw; ; {
			p, err := f.ops.ListQuarantined(f.ctx, f.admin, f.query(q, QuarantineParams))
			if err != nil {
				return code(err)
			}
			for _, v := range p.Items {
				out = append(out, v.SHA256[:4])
			}
			if p.Next == "" {
				return strings.Join(out, " ")
			}
			q = joinQuery(raw, "cursor="+p.Next)
		}
	}
	all := list("")
	for _, c := range []struct{ raw, want string }{
		{"limit=1", all},
		{"cause=blob-damaged", damaged[:4]},
		{"package=worse", worse[:4]},
		{"mirror=pypi-main", damaged[:4]},
		{"mirror=npm-main&cause=malware", evil[:4]},
		{"cause=other", service.ProblemInvalidRequest},
		{"mirror=Bad", service.ProblemInvalidRequest},
		{"package=" + strings.Repeat("p", 2000), service.ProblemInvalidRequest},
		{"sort=size", service.ProblemInvalidRequest},
		{"cursor=x", service.ProblemInvalidRequest},
	} {
		if got := list(c.raw); got != c.want {
			t.Errorf("%s: %q, want %q", c.raw, got, c.want)
		}
	}
	if !strings.HasPrefix(all, damaged[:4]) || len(strings.Fields(all)) != 3 {
		t.Errorf("newest first: %s", all)
	}
	if got := list("sort=quarantined_at"); !strings.HasSuffix(got, damaged[:4]) {
		t.Errorf("oldest first: %s", got)
	}
	if _, err := f.ops.ListQuarantined(f.ctx, f.status, f.query("", QuarantineParams)); code(err) !=
		service.ProblemForbidden {
		t.Errorf("without the scope: %v", err)
	}
	_ = f.st.Close()
	if _, err := f.ops.ListQuarantined(f.ctx, f.admin, f.query("", QuarantineParams)); code(err) !=
		service.ProblemInternal {
		t.Errorf("a closed database: %v", err)
	}
}

// isEvil reports whether v is the file of evil, held on this node, as quarantineFixture puts it.
func isEvil(v QuarantinedView) bool {
	return v.Present && v.Cause == "malware" && v.Package == "evil" && v.Report == "MAL-2026-1" && v.Size != nil &&
		*v.Size == 10 && strings.Join(v.Mirrors, ",") == "npm-main" && len(v.ETag) == 34
}

// isDamaged reports whether v is the damaged blob of quarantineFixture, which has no copy on this node.
func isDamaged(v QuarantinedView) bool {
	return v.Cause == "blob-damaged" && v.Type == "" && v.Size != nil && *v.Size == 10 && !v.Present
}

func TestGetQuarantined(t *testing.T) {
	f, evil, worse, damaged := quarantineFixture(t)
	v, err := f.ops.GetQuarantined(f.ctx, f.admin, evil)
	if err != nil || !isEvil(v) {
		t.Errorf("evil: %+v, %v", v, err)
	}
	w, err := f.ops.GetQuarantined(f.ctx, f.admin, worse)
	if err != nil || w.Present || w.Size != nil || w.Mirrors != nil {
		t.Errorf("worse: %+v, %v", w, err)
	}
	d, err := f.ops.GetQuarantined(f.ctx, f.admin, damaged)
	if err != nil || !isDamaged(d) {
		t.Errorf("damaged: %+v, %v", d, err)
	}
	// present is node state: the ETag is the same on a node that holds no copy.
	if f.ops.present(evil) != true || etagOf(v) != func() string { v.Present = false; return etagOf(v) }() {
		t.Error("the ETag depends on present")
	}
}

func TestGetQuarantinedRefusals(t *testing.T) {
	f, evil, _, _ := quarantineFixture(t)
	for _, sum := range []string{"ABC", strings.Repeat("e", 64)} {
		if _, err := f.ops.GetQuarantined(f.ctx, f.admin, sum); code(err) != service.ProblemNotFound {
			t.Errorf("%s: %v", sum, err)
		}
	}
	if _, err := f.ops.GetQuarantined(f.ctx, f.status, evil); code(err) != service.ProblemForbidden {
		t.Errorf("without the scope: %v", err)
	}
	_ = f.st.Close()
	if _, err := f.ops.GetQuarantined(f.ctx, f.admin, evil); code(err) != service.ProblemInternal {
		t.Errorf("a closed database: %v", err)
	}
}

func TestDeleteQuarantined(t *testing.T) {
	f, evil, worse, _ := quarantineFixture(t)
	v, err := f.ops.GetQuarantined(f.ctx, f.admin, evil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, sum string
		who       service.APICaller
		ifMatch   []string
		want      string
	}{
		{"without the scope", evil, f.status, []string{v.ETag}, service.ProblemForbidden},
		{"without If-Match", evil, f.admin, nil, service.ProblemPreconditionRequired},
		{"stale", evil, f.admin, []string{`"0123"`}, service.ProblemPreconditionFailed},
		{"unknown", strings.Repeat("e", 64), f.admin, []string{v.ETag}, service.ProblemNotFound},
	}
	for _, c := range cases {
		if err := f.ops.DeleteQuarantined(f.ctx, c.who, c.sum, c.ifMatch); code(err) != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
	if err := f.ops.DeleteQuarantined(f.ctx, f.admin, evil, []string{v.ETag}); err != nil {
		t.Fatal(err)
	}
	e := f.lastAudit()
	if e.Kind != "quarantine.delete" || e.Package != "evil" || !strings.Contains(string(e.Details), evil) {
		t.Errorf("audit: %+v %s", e, e.Details)
	}
	d, _ := blob.ParseDigest(evil)
	if ok, err := f.blobs.InQuarantine(d); ok || err != nil {
		t.Errorf("the copy is still there: %v", err)
	}
	if _, err := f.ops.GetQuarantined(f.ctx, f.admin, evil); code(err) != service.ProblemNotFound {
		t.Errorf("a deleted file: %v", err)
	}
	if err := f.ops.DeleteQuarantined(f.ctx, f.admin, evil, []string{v.ETag}); code(err) != service.ProblemNotFound {
		t.Errorf("a second delete: %v", err)
	}
	// A mark without a copy on this node: the delete removes the mark, and no file.
	w, _ := f.ops.GetQuarantined(f.ctx, f.admin, worse)
	if err := f.ops.DeleteQuarantined(f.ctx, f.admin, worse, []string{w.ETag}); err != nil {
		t.Errorf("a mark without a copy: %v", err)
	}
}

// TestDeleteQuarantinedWithoutBlobs: a node without a storage folder removes the rows and logs nothing.
func TestDeleteQuarantinedWithoutBlobs(t *testing.T) {
	f, evil, _, _ := quarantineFixture(t)
	ops := New(f.newAPIWithout())
	v, err := ops.GetQuarantined(f.ctx, f.admin, evil)
	if err != nil || v.Present {
		t.Fatalf("get: %+v, %v", v, err)
	}
	if err := ops.DeleteQuarantined(f.ctx, f.admin, evil, []string{v.ETag}); err != nil {
		t.Error(err)
	}
	if _, err := ops.QuarantinedContent(f.ctx, f.admin, evil); code(err) != service.ProblemNotFound {
		t.Errorf("download without blobs: %v", err)
	}
	if err := ops.removeCopy("x"); err != nil {
		t.Errorf("removeCopy without blobs: %v", err)
	}
}

// TestDeleteQuarantinedRace: a file that another call deleted between the read and the change is not-found.
func TestDeleteQuarantinedRace(t *testing.T) {
	f, evil, _, _ := quarantineFixture(t)
	v, _ := f.ops.GetQuarantined(f.ctx, f.admin, evil)
	err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error { return a.RemoveQuarantined(f.ctx, evil) })
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ops.DeleteQuarantined(f.ctx, f.admin, evil, []string{v.ETag}); code(err) != service.ProblemNotFound {
		t.Errorf("deleted meanwhile: %v", err)
	}
}

// TestRemoveCopyFails: a copy that cannot be removed fails the delete, which changes nothing: the file stays in
// quarantine and in the lists, no entry is written, and the log has a fixed text.
func TestRemoveCopyFails(t *testing.T) {
	f, evil, _, _ := quarantineFixture(t)
	v, err := f.ops.GetQuarantined(f.ctx, f.admin, evil)
	if err != nil {
		t.Fatal(err)
	}
	before := f.lastAudit()
	_ = f.blobs.Close()
	if err := f.ops.DeleteQuarantined(f.ctx, f.admin, evil, []string{v.ETag}); code(err) != service.ProblemInternal {
		t.Errorf("delete: %v", err)
	}
	if !strings.Contains(f.logs.String(), "cannot be deleted from the disk") || strings.Contains(f.logs.String(), evil) {
		t.Errorf("log: %s", f.logs.String())
	}
	if after, err := f.ops.GetQuarantined(f.ctx, f.admin, evil); err != nil || after.ETag != v.ETag {
		t.Errorf("the file left the lists: %+v, %v", after, err)
	}
	if f.lastAudit().ID != before.ID {
		t.Error("a failed delete wrote an audit log entry")
	}
}

// TestDeleteQuarantinedChangedMeanwhile: the ETag is compared in the transaction of the delete, so a file that
// changed after the first read is not deleted.
func TestDeleteQuarantinedChangedMeanwhile(t *testing.T) {
	f, evil, _, _ := quarantineFixture(t)
	v, err := f.ops.GetQuarantined(f.ctx, f.admin, evil)
	if err != nil {
		t.Fatal(err)
	}
	afterRead = func() {
		if err := f.st.PutBlobUse(f.ctx, "pypi-main", evil, start, time.Time{}); err != nil {
			t.Error(err)
		}
	}
	defer func() { afterRead = nil }()
	if err := f.ops.DeleteQuarantined(f.ctx, f.admin, evil, []string{v.ETag}); code(err) !=
		service.ProblemPreconditionFailed {
		t.Errorf("a file that changed: %v", err)
	}
	if _, err := f.ops.GetQuarantined(f.ctx, f.admin, evil); err != nil {
		t.Errorf("the changed file was deleted: %v", err)
	}
}

// TestDownloadsPerNode: at most 2 downloads run at once on a node; another is rate-limited until one ends, and a
// download that fails before it starts leaves its place.
func TestDownloadsPerNode(t *testing.T) {
	f, evil, worse, _ := quarantineFixture(t)
	first, err := f.ops.QuarantinedContent(f.ctx, f.admin, evil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ops.QuarantinedContent(f.ctx, f.admin, worse); code(err) != service.ProblemNotFound {
		t.Fatalf("no copy: %v", err)
	}
	second, err := f.ops.QuarantinedContent(f.ctx, f.admin, evil)
	if err != nil {
		t.Fatalf("a failed download kept its place: %v", err)
	}
	_, err = f.ops.QuarantinedContent(f.ctx, f.admin, evil)
	if p := service.AsProblem(err); p.Code != service.ProblemRateLimited || p.RetryAfter <= 0 {
		t.Errorf("a third download: %+v", p)
	}
	if err := first.Write(io.Discard); err != nil {
		t.Fatal(err)
	}
	third, err := f.ops.QuarantinedContent(f.ctx, f.admin, evil)
	if err != nil {
		t.Errorf("after a download ended: %v", err)
	} else {
		_ = third.Write(io.Discard)
	}
	_ = second.Write(io.Discard)
}

func TestQuarantinedContent(t *testing.T) {
	f, evil, worse, _ := quarantineFixture(t)
	d, err := f.ops.QuarantinedContent(f.ctx, f.admin, evil)
	if err != nil || d.Name != evil || d.Size != 10 {
		t.Fatalf("content: %+v, %v", d, err)
	}
	e := f.lastAudit()
	if e.Kind != "quarantine.download" || e.Package != "evil" || e.Address != "192.0.2.1" {
		t.Errorf("audit: %+v", e)
	}
	var buf bytes.Buffer
	if err := d.Write(&buf); err != nil || buf.String() != "evil bytes" {
		t.Errorf("write: %q, %v", buf.String(), err)
	}
	cases := []struct {
		name, sum string
		who       service.APICaller
		want      string
	}{
		{"without the scope", evil, f.status, service.ProblemForbidden},
		{"bad name", "ABC", f.admin, service.ProblemNotFound},
		{"unknown", strings.Repeat("e", 64), f.admin, service.ProblemNotFound},
		{"no copy", worse, f.admin, service.ProblemNotFound},
	}
	for _, c := range cases {
		if _, err := f.ops.QuarantinedContent(f.ctx, c.who, c.sum); code(err) != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
	f.damage(evil)
	if _, err := f.ops.QuarantinedContent(f.ctx, f.admin, evil); code(err) != service.ProblemInternal ||
		!strings.Contains(f.logs.String(), "does not match its name") {
		t.Errorf("a damaged copy: %v", err)
	}
}

// TestQuarantinedContentFailures: a storage folder that cannot be read is internal, and a download whose audit log
// entry cannot be written sends nothing.
func TestQuarantinedContentFailures(t *testing.T) {
	f, evil, _, _ := quarantineFixture(t)
	_ = f.blobs.Close()
	if _, err := f.ops.QuarantinedContent(f.ctx, f.admin, evil); code(err) != service.ProblemInternal {
		t.Errorf("a closed storage folder: %v", err)
	}
	// The audit log refuses a text that looks like a token, so the entry of a file whose mark names such a
	// package cannot be written: the download sends nothing, and the delete changes nothing.
	g := newFixture(t)
	bad := g.quarantined("mirror_api_x", []byte("odd bytes"))
	if _, err := g.ops.QuarantinedContent(g.ctx, g.admin, bad); code(err) != service.ProblemAuditUnavailable {
		t.Errorf("download: %v", err)
	}
	v, err := g.ops.GetQuarantined(g.ctx, g.admin, bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.ops.DeleteQuarantined(g.ctx, g.admin, bad, []string{v.ETag}); code(err) !=
		service.ProblemAuditUnavailable {
		t.Errorf("delete: %v", err)
	}
	if _, err := g.ops.GetQuarantined(g.ctx, g.admin, bad); err != nil {
		t.Errorf("the refused delete removed the file: %v", err)
	}
}
