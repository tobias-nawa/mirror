// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/store"
)

func wantStatus(t *testing.T, got int, body string, want int, code string) {
	t.Helper()
	if got != want {
		t.Fatalf("status = %d (%s), want %d", got, body, want)
	}
	if code != "" && !strings.HasPrefix(body, code+":") {
		t.Fatalf("body = %q, want code %s", body, code)
	}
}

func TestMetadataHidesYoungVersions(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo",
		ver{v: "1.0", published: old, files: []upFile{{name: "demo-1.0.tar.gz", content: "one"}}},
		ver{v: "2.0", published: young, files: []upFile{{name: "demo-2.0.tar.gz", content: "two"}}})
	status, body := e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if !strings.Contains(body, "1.0\n") || !strings.Contains(body, repoURL+"/pypi/main/file/demo@1.0/") {
		t.Errorf("body = %q, want version 1.0 with a mirror URL", body)
	}
	if strings.Contains(body, "2.0") {
		t.Errorf("body = %q, shows the young version", body)
	}
	status, body = e.get("file/demo@2.0/demo-2.0.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "cooldown-active")
	if !strings.Contains(body, "published 1 day ago and the cooldown is 3 days") {
		t.Errorf("body = %q, want the age and the cooldown", body)
	}
	if e.up.count("/files/demo/demo-2.0.tar.gz") != 0 {
		t.Error("a blocked file was fetched")
	}
	if got := e.kinds(); !slices.Equal(got, []string{"package.block cooldown-active"}) {
		t.Errorf("audit log = %q", got)
	}
}

func TestMetadataEveryVersionHidden(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo",
		ver{v: "1.0", published: young.Add(-time.Hour), files: []upFile{{name: "a.tar.gz", content: "a"}}},
		ver{v: "2.0", published: young, files: []upFile{{name: "b.tar.gz", content: "b"}}})
	status, body := e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "cooldown-active")
	if !strings.Contains(body, "demo 2.0") {
		t.Errorf("body = %q, want the newest version", body)
	}
}

func TestMetadataWithoutFiles(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old}, ver{v: "2.0", published: young},
		ver{v: "3.0"})
	status, body := e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if body != "1.0\n" {
		t.Errorf("body = %q, want 1.0 only", body)
	}
}

func TestMetadataWithoutPackage(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	status, body := e.get("root", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if e.up.total() != 0 {
		t.Error("the root list asked the upstream")
	}
}

func TestMetadataRaw(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.adapter.rewrites = false
	e.publish("demo", ver{v: "1.0", published: old})
	status, body := e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if !strings.HasPrefix(body, "[") {
		t.Errorf("body = %q, want the upstream document", body)
	}
}

func TestMetadataErrors(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("broken", ver{v: "1.0", published: old})
	e.up.set("/doc/down", upDoc{status: http.StatusBadGateway})
	e.up.set("/doc/garbage", upDoc{body: []byte("{")})
	tests := []struct {
		path, code string
		status     int
	}{
		{"meta/missing", ecosystem.CodeNotFound, http.StatusNotFound},
		{"meta/down", ecosystem.CodeUpstreamUnavailable, http.StatusForbidden},
		{"meta/garbage", ecosystem.CodeUpstreamUnavailable, http.StatusForbidden},
		{"meta/broken", ecosystem.CodeUpstreamUnavailable, http.StatusForbidden},
		{"unknown", ecosystem.CodeNotFound, http.StatusNotFound},
		{"nokind", ecosystem.CodeNotFound, http.StatusNotFound},
		{"file/missing@1.0/x.tar.gz", ecosystem.CodeNotFound, http.StatusNotFound},
		{"file/broken@1.0/x.tar.gz", ecosystem.CodeNotFound, http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			status, body := e.get(tt.path, goodToken)
			wantStatus(t, status, body, tt.status, tt.code)
		})
	}
}

func TestFileServedOnceFetched(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old,
		files: []upFile{{name: "demo-1.0.tar.gz", content: "payload", hashes: []string{algSHA256, algSHA512}}}})
	for range 2 {
		status, body := e.get("file/demo@1.0/demo-1.0.tar.gz", goodToken)
		wantStatus(t, status, body, http.StatusOK, "")
		if body != "payload" {
			t.Fatalf("body = %q", body)
		}
	}
	if n := e.up.count("/files/demo/demo-1.0.tar.gz"); n != 1 {
		t.Errorf("the upstream sent the file %d times, want 1", n)
	}
	want := []string{"package.first-download ", "package.serve ok", "package.serve ok"}
	if got := e.kinds(); !slices.Equal(got, want) {
		t.Errorf("audit log = %q, want %q", got, want)
	}
	rec, err := e.st.HashRecord(context.Background(), store.HashKey{Type: "pypi", Package: "demo", Version: "1.0",
		File: "file/demo@1.0/demo-1.0.tar.gz"})
	if err != nil || rec.Source != store.FromUpstream || rec.TypeHashAlg != algSHA512 || rec.Size != 7 {
		t.Errorf("hash record = %+v, %v", rec, err)
	}
	x := e.entries()[2]
	if x.Actor != "token:t1" || x.Port != "repository" || x.Mirror != "main" || x.Package != "demo" {
		t.Errorf("serve entry = %+v", x)
	}
}

func TestChangedUpstreamHashBlocked(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "first"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "second"}}})
	status, body = e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeHashMismatch)
	status, body = e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeHashMismatch)
	got := e.kinds()
	if got[len(got)-2] != "package.block hash-mismatch" {
		t.Errorf("audit log = %q, want a block hash-mismatch", got)
	}
	if n := e.up.count("/files/demo/a.tar.gz"); n != 1 {
		t.Errorf("the upstream sent the file %d times, want 1", n)
	}
}

func TestDownloadDiffersFromStatedHash(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "stated"}}})
	e.up.set("/files/demo/a.tar.gz", upDoc{body: []byte("sent")})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeDownloadMismatch)
	_, err := e.st.HashRecord(context.Background(), store.HashKey{Type: "pypi", Package: "demo", Version: "1.0",
		File: "file/demo@1.0/a.tar.gz"})
	if err == nil {
		t.Error("a hash record was written for bytes that differ from the stated hash")
	}
	if n := countBlobs(t, e.blobDir); n != 0 {
		t.Errorf("%d blobs stored, want 0", n)
	}
}

func TestHashMissing(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{
		{name: "none.tar.gz", content: "x", hashes: []string{"none"}},
		{name: "md5.tar.gz", content: "y", hashes: []string{"other"}},
	}})
	for _, f := range []string{"none.tar.gz", "md5.tar.gz"} {
		status, body := e.get("file/demo@1.0/"+f, goodToken)
		wantStatus(t, status, body, http.StatusForbidden, codeHashMissing)
	}
	// Check 4 runs on the list too: a file without a hash the core can compute is left out.
	status, body := e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeHashMissing)
	if e.up.count("/files/demo/none.tar.gz")+e.up.count("/files/demo/md5.tar.gz") != 0 {
		t.Error("a file without a usable hash was fetched")
	}
}

func TestPrivateNamespaceNeverAsksUpstream(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) {
		s.Types["pypi"] = &config.TypeSettings{PrivateNamespaces: []string{"acme-tool"}}
	})
	e.publish("acme-tool", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "a"}}})
	for _, p := range []string{"meta/acme-tool", "file/acme-tool@1.0/a.tar.gz"} {
		status, body := e.get(p, goodToken)
		wantStatus(t, status, body, http.StatusForbidden, "private-namespace")
	}
	if e.up.total() != 0 {
		t.Errorf("the upstream was asked %d times", e.up.total())
	}
}

func TestExternalSourceBlocked(t *testing.T) {
	e := newEnv(t, "npm", nil)
	e.publish("demo",
		ver{v: "1.0.0", published: old, files: []upFile{{name: "a.tgz", content: "a"}}},
		ver{v: "1.1.0", published: old, external: true, files: []upFile{{name: "b.tgz", content: "b"}}})
	status, body := e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if strings.Contains(body, "1.1.0") {
		t.Errorf("body = %q, shows the version with an external source", body)
	}
	status, body = e.get("file/demo@1.1.0/b.tgz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "external-source")
}

func TestPublishTimePinned(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: young, files: []upFile{{name: "a.tar.gz", content: "a"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "cooldown-active")
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "a"}}})
	for range 2 {
		status, body = e.get("file/demo@1.0/a.tar.gz", goodToken)
		wantStatus(t, status, body, http.StatusForbidden, "cooldown-active")
	}
	changes := 0
	for _, x := range e.entries() {
		if x.Kind == string(audit.PublishTimeChange) {
			changes++
			if x.Code != codePublishTimeChanged || x.Version != "1.0" {
				t.Errorf("change entry = %+v", x)
			}
		}
	}
	if changes != 1 {
		t.Errorf("%d publish time changes in the audit log, want 1", changes)
	}
	got, err := e.st.PublishTime(context.Background(), store.PublishKey{Type: "pypi", Package: "demo",
		Version: "1.0"})
	if err != nil || !got.Published.Equal(young) {
		t.Errorf("stored publish time = %v, %v; want %v", got, err, young)
	}
}

func TestFilePublishTime(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{
		{name: "old.whl", content: "o", published: old},
		{name: "new.whl", content: "n", published: young},
	}})
	status, body := e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if !strings.Contains(body, "old.whl") || strings.Contains(body, "new.whl") {
		t.Errorf("body = %q, want old.whl only", body)
	}
	status, body = e.get("file/demo@1.0/new.whl", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "cooldown-active")
	status, body = e.get("file/demo@1.0/old.whl", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
}

func TestPublishTimeMissing(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", files: []upFile{{name: "a.tar.gz", content: "a"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "publish-time-missing")
}

func TestDeletedBlobFetchedAgain(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "a"}}})
	path := "file/demo@1.0/a.tar.gz"
	status, body := e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	removeBlobs(t, e.blobDir)
	status, body = e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if body != "a" || e.up.count("/files/demo/a.tar.gz") != 2 {
		t.Errorf("body = %q after %d fetches", body, e.up.count("/files/demo/a.tar.gz"))
	}
	// The upstream now sends other bytes under the same stated hash.
	removeBlobs(t, e.blobDir)
	e.up.set("/files/demo/a.tar.gz", upDoc{body: []byte("b")})
	status, body = e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeDownloadMismatch)
}

func TestDamagedBlobFetchedAgain(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "abc"}}})
	path := "file/demo@1.0/a.tar.gz"
	status, body := e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	for _, p := range blobPaths(t, e.blobDir) {
		if err := os.WriteFile(p, []byte("xyz"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	status, body = e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if body != "abc" {
		t.Errorf("body = %q, want the verified bytes", body)
	}
	// The damaged bytes are in quarantine, recorded with the cause and both hashes, so the admin API lists them.
	q, err := e.st.QuarantinedFile(context.Background(), digestOf("xyz"))
	if err != nil || q.Cause != store.CauseBlobDamaged || q.Expected != digestOf("abc") {
		t.Errorf("the record of the damaged file: %+v, %v", q.QuarantineFile, err)
	}
}

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// TestGoFirstDownload checks decision 0042: a Go module in a private namespace has no stated hash, and its first
// download decides the record. Later bytes that differ are blocked.
func TestGoFirstDownload(t *testing.T) {
	e := newEnv(t, "go", func(s *config.Settings) {
		s.Types["go"] = &config.TypeSettings{PrivateNamespaces: []string{"corp.example/tool"}}
		s.Mirrors["main"].Policy.ServePrivateNamespaces = []string{"corp.example/tool"}
	})
	mod := ver{v: "v1.0.0", published: old,
		files: []upFile{{name: "v1.0.0.mod", content: "module corp.example/tool\n", hashes: []string{"none"}}}}
	e.publish("corp.example/tool", mod)
	path := "file/corp.example/tool@v1.0.0/v1.0.0.mod"
	status, body := e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	rec, err := e.st.HashRecord(context.Background(), store.HashKey{Type: "go", Package: "corp.example/tool",
		Version: "v1.0.0", File: path})
	if err != nil || rec.Source != store.FromFirstDownload || rec.TypeHashAlg != algH1 {
		t.Fatalf("hash record = %+v, %v", rec, err)
	}
	removeBlobs(t, e.blobDir)
	e.up.set("/files/corp.example/tool/v1.0.0.mod", upDoc{body: []byte("module corp.example/evil\n")})
	status, body = e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeHashMismatch)
	got := e.kinds()
	if got[0] != "package.first-download " || got[len(got)-1] != "package.block hash-mismatch" {
		t.Errorf("audit log = %q", got)
	}
	x := e.entries()[len(got)-1]
	if !strings.Contains(string(x.Details), "expected-sha256") {
		t.Errorf("block details = %s", x.Details)
	}
}

func TestConcurrentRequestsFetchOnce(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "shared"}}})
	e.up.mu.Lock()
	e.up.hold, e.up.arrived = make(chan struct{}), make(chan struct{}, 1)
	e.up.mu.Unlock()
	const n = 6
	var wg sync.WaitGroup
	bodies := make([]string, n)
	for i := range n {
		wg.Go(func() { _, bodies[i] = e.get("file/demo@1.0/a.tar.gz", goodToken) })
	}
	<-e.up.arrived
	// Every request reads the metadata before it joins the download.
	for e.up.count("/doc/demo") < n {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	close(e.up.hold)
	wg.Wait()
	for i, b := range bodies {
		if b != "shared" {
			t.Errorf("request %d got %q", i, b)
		}
	}
	if c := e.up.count("/files/demo/a.tar.gz"); c != 1 {
		t.Errorf("the upstream sent the file %d times, want 1", c)
	}
}

func TestMalwareQuarantine(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "a"}}})
	path := "file/demo@1.0/a.tar.gz"
	status, body := e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	e.feed.mu.Lock()
	e.feed.listed["demo@1.0"] = true
	e.feed.mu.Unlock()
	status, body = e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "malware")
	if n := countBlobs(t, e.blobDir); n != 0 {
		t.Errorf("%d blobs left in the store, want 0", n)
	}
	e.feed.mu.Lock()
	e.feed.broken = true
	e.feed.mu.Unlock()
	status, body = e.get(path, goodToken)
	wantStatus(t, status, body, http.StatusForbidden, "feed-unavailable")
}

func TestSizeLimit(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) {
		limit := config.Size(4)
		s.Mirrors["main"].Cache.MaxArtifactSize = &limit
	})
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "too large"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, ecosystem.CodeSizeLimit)
}

func TestFileUpstreamFailure(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "a"}}})
	e.up.set("/files/demo/a.tar.gz", upDoc{status: http.StatusInternalServerError})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, ecosystem.CodeUpstreamUnavailable)
}

// blobPaths returns every file in the blob folder of the store (blob.Open documents the layout).
func blobPaths(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(filepath.Join(dir, "blobs", "sha256"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func countBlobs(t *testing.T, dir string) int { return len(blobPaths(t, dir)) }

func removeBlobs(t *testing.T, dir string) {
	t.Helper()
	paths := blobPaths(t, dir)
	if len(paths) == 0 {
		t.Fatal("no blob to remove")
	}
	for _, p := range paths {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
}
