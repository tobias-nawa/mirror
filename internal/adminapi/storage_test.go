// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// stFake is the part of fakeCore for storage, quarantine, releases, and the export: what the routes passed, and
// what the core answers.
type stFake struct {
	args    []string
	ifMatch []string
	release admin.ReleaseView
	req     admin.ReleaseRequest
	stream  func(io.Writer) error
	// limit is the time left to the call of the last download, from its context.
	limit time.Duration
}

func (f *fakeCore) Storage(context.Context, admin.Caller) (admin.StorageView, error) {
	return admin.StorageView{Node: "node-1"}, f.readErr
}

func (f *fakeCore) ListBlobs(context.Context, admin.Caller, admin.Query) (admin.BlobPage, error) {
	return admin.BlobPage{Items: []admin.BlobView{{SHA256: "b"}}, Next: "n"}, f.readErr
}

func (f *fakeCore) ListBlobUses(_ context.Context, _ admin.Caller, sum string, _ admin.Query) (admin.BlobUsePage,
	error) {
	f.st.args = append(f.st.args, sum)
	return admin.BlobUsePage{}, f.readErr
}

func (f *fakeCore) ListQuarantined(context.Context, admin.Caller, admin.Query) (admin.QuarantinedPage, error) {
	return admin.QuarantinedPage{Items: []admin.QuarantinedView{{SHA256: "q"}}}, f.readErr
}

func (f *fakeCore) GetQuarantined(_ context.Context, _ admin.Caller, sum string) (admin.QuarantinedView, error) {
	f.st.args = append(f.st.args, sum)
	return admin.QuarantinedView{SHA256: sum, ETag: `"q"`}, f.readErr
}

func (f *fakeCore) DeleteQuarantined(_ context.Context, _ admin.Caller, sum string, ifMatch []string) error {
	f.st.args, f.st.ifMatch = append(f.st.args, sum), ifMatch
	return f.readErr
}

func (f *fakeCore) EvictBlob(_ context.Context, _ admin.Caller, sum string) error {
	f.st.args = append(f.st.args, sum)
	return f.readErr
}

func (f *fakeCore) QuarantinedContent(ctx context.Context, _ admin.Caller, sum string) (admin.Download, error) {
	f.st.args = append(f.st.args, sum)
	if d, ok := ctx.Deadline(); ok {
		f.st.limit = time.Until(d)
	}
	return admin.Download{Name: sum, Size: 5, Write: f.st.stream}, f.readErr
}

func (f *fakeCore) ListReleases(context.Context, admin.Caller, admin.Query) (admin.ReleasePage, error) {
	return admin.ReleasePage{Items: []admin.ReleaseView{f.st.release}}, f.readErr
}

func (f *fakeCore) GetRelease(_ context.Context, _ admin.Caller, id string) (admin.ReleaseView, error) {
	f.st.args = append(f.st.args, id)
	return f.st.release, f.readErr
}

func (f *fakeCore) CreateRelease(_ context.Context, _ admin.Caller, body func(*admin.ReleaseRequest) error) (
	admin.ReleaseView, error) {
	if err := body(&f.st.req); err != nil {
		return admin.ReleaseView{}, err
	}
	return f.st.release, f.readErr
}

func (f *fakeCore) DeleteRelease(_ context.Context, _ admin.Caller, id string, ifMatch []string) error {
	f.st.args, f.st.ifMatch = append(f.st.args, id), ifMatch
	return f.readErr
}

func (f *fakeCore) ExportAudit(context.Context, admin.Caller, admin.Query) (admin.AuditExport, error) {
	return admin.AuditExport{Name: "mirror-audit-node-1-20261218T140500Z.jsonl", Write: f.st.stream}, f.readErr
}

func TestStorageRoutes(t *testing.T) {
	f := &fakeCore{st: stFake{release: admin.ReleaseView{ID: "7", ETag: `"r"`},
		stream: func(w io.Writer) error { _, err := io.WriteString(w, "bytes"); return err }}}
	h := Handler(Routes(f, Options{}), nil)
	sum := strings.Repeat("a", 64)
	for target, want := range map[string]string{
		"GET /api/v1/storage":                        `200 {"node":"node-1"`,
		"GET /api/v1/storage/blobs":                  `200 {"items":[{"sha256":"b"`,
		"GET /api/v1/storage/blobs/" + sum + "/uses": `200 {"items":[]}`,
		"GET /api/v1/quarantine":                     `200 {"items":[{"sha256":"q"`,
		"GET /api/v1/quarantine/" + sum:              `200 {"sha256":"` + sum,
		"DELETE /api/v1/quarantine/" + sum:           `204 `,
		"DELETE /api/v1/storage/blobs/" + sum:        `204 `,
		"GET /api/v1/malware-releases":               `200 {"items":[{"id":"7"`,
		"GET /api/v1/malware-releases/7":             `200 {"id":"7"`,
		"DELETE /api/v1/malware-releases/7":          `204 `,
	} {
		method, path, _ := strings.Cut(target, " ")
		w := serve(h, method, path, "If-Match", `"x"`)
		if got := fmt.Sprintf("%d %s", w.Code, w.Body); !strings.HasPrefix(got, want) {
			t.Errorf("%s: %s, want %s", target, got, want)
		}
	}
	if fmt.Sprint(f.st.ifMatch) != `["x"]` {
		t.Errorf("If-Match %v", f.st.ifMatch)
	}
	w := serve(h, "GET", "/api/v1/quarantine/"+sum)
	if w.Header().Get("ETag") != `"q"` {
		t.Errorf("the ETag of a file in quarantine: %v", w.Header())
	}
}

// TestQuarantineContentIsADownload: the bytes leave as an attachment named by the sha256, with nosniff and in a
// sandbox, so that no browser shows or runs them.
func TestQuarantineContentIsADownload(t *testing.T) {
	f := &fakeCore{st: stFake{stream: func(w io.Writer) error { _, err := io.WriteString(w, "bytes"); return err }}}
	h := Handler(Routes(f, Options{}), nil)
	sum := strings.Repeat("b", 64)
	w := serve(h, "GET", "/api/v1/quarantine/"+sum+"/content")
	if w.Code != 200 || w.Body.String() != "bytes" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	for name, want := range map[string]string{"Content-Type": "application/octet-stream",
		"Content-Disposition": "attachment; filename=" + sum, "Content-Length": "5",
		"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox"} {
		if got := w.Header().Get(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	// A download can take as long as an export, not only the time limit of a call.
	if f.st.limit <= admin.CallTimeout || f.st.limit > admin.ExportTimeout {
		t.Errorf("the time limit of a download: %v", f.st.limit)
	}
	w = serve(h, "GET", "/api/v1/audit/export?since=2026-01-01T00:00:00Z")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/jsonl" ||
		w.Header().Get("Content-Disposition") != "attachment; filename=mirror-audit-node-1-20261218T140500Z.jsonl" {
		t.Errorf("export: %d %v", w.Code, w.Header())
	}
	f.readErr = admin.NewProblem(admin.ProblemNotFound, "x")
	if w := serve(h, "GET", "/api/v1/quarantine/"+sum+"/content"); w.Code != 404 ||
		w.Header().Get("Content-Disposition") != "" {
		t.Errorf("a missing file: %d %v", w.Code, w.Header())
	}
	if w := serve(h, "GET", "/api/v1/audit/export"); w.Code != 404 {
		t.Errorf("a refused export: %d", w.Code)
	}
}

func TestCreateReleaseRoute(t *testing.T) {
	f := &fakeCore{st: stFake{release: admin.ReleaseView{ID: "7", ETag: `"r"`}}}
	h := Handler(Routes(f, Options{}), nil)
	w := send(h, "POST", "/api/v1/malware-releases", "application/json", `{"mirror":"npm-main","package":"p",`+
		`"version":"1","owner":"alice","reason":"false report","expires":"2027-01-01T00:00:00Z"}`)
	if w.Code != http.StatusCreated || w.Header().Get("Location") != "/api/v1/malware-releases/7" ||
		w.Header().Get("ETag") != `"r"` {
		t.Errorf("%d %v %s", w.Code, w.Header(), w.Body)
	}
	if r := f.st.req; r.Mirror != "npm-main" || r.Owner != "alice" || r.Expires.Year() != 2027 {
		t.Errorf("the core got %+v", r)
	}
	for _, body := range []string{`{"expires":"tomorrow"}`, `{"unknown":1}`} {
		if w := send(h, "POST", "/api/v1/malware-releases", "application/json", body); w.Code != 400 {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
	f.readErr = errors.New("disk")
	for _, target := range []string{"/api/v1/storage", "/api/v1/storage/blobs", "/api/v1/quarantine",
		"/api/v1/malware-releases", "/api/v1/storage/blobs/" + strings.Repeat("a", 64) + "/uses",
		"/api/v1/malware-releases/7"} {
		if w := serve(h, "GET", target); w.Code != 500 {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	if w := send(h, "POST", "/api/v1/malware-releases", "application/json", `{"expires":"2027-01-01T00:00:00Z"}`); w.Code != 500 {
		t.Errorf("create: %d", w.Code)
	}
}

// FuzzReleaseBody sends any body to createMalwareRelease: the route passes the members it decoded to the core, or
// answers a problem of the body, and never panics.
func FuzzReleaseBody(f *testing.F) {
	for _, s := range []string{`{"mirror":"m","package":"p","version":"1","owner":"o","reason":"r",` +
		`"expires":"2027-01-01T00:00:00Z"}`, `{"expires":"2027-01-01T00:00:00Z"}`, `{}`, `[]`, `{"expires":"x"}`,
		`{"mirror":1}`, `{"reason":"a","reason":"b"}`, `{"zz":1}`, "{\"owner\":\"\xff\"}", ``} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		fc := &fakeCore{st: stFake{release: admin.ReleaseView{ID: "1"}}}
		w := send(Handler(Routes(fc, Options{}), nil), "POST", "/api/v1/malware-releases", "application/json", raw)
		switch w.Code {
		case http.StatusCreated:
			var b releaseBody
			if err := json.Unmarshal([]byte(raw), &b); err != nil || b.Mirror != fc.st.req.Mirror ||
				b.Owner != fc.st.req.Owner || fc.st.req.Expires.IsZero() != (b.Expires == "") {
				t.Errorf("%q decoded as %+v", raw, fc.st.req)
			}
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
			if fc.st.req != (admin.ReleaseRequest{}) {
				t.Errorf("%q: a refused body reached the core: %+v", raw, fc.st.req)
			}
		default:
			t.Errorf("%q: %d %s", raw, w.Code, w.Body)
		}
	})
}
