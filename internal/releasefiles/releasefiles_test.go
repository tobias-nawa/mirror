// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package releasefiles

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/release"
)

// server serves files by path; a path in status answers with that code, and a header names what the client sent.
type server struct {
	files  map[string]string
	status map[string]int
	sent   []string
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.sent = append(s.sent, r.Header.Get("User-Agent")+" "+r.URL.RawQuery+" "+r.Header.Get("Cookie"))
	if code, ok := s.status[r.URL.Path]; ok {
		w.WriteHeader(code)
		return
	}
	b, ok := s.files[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if strings.HasSuffix(r.URL.Path, "chunked") {
		w.(http.Flusher).Flush()
	} else {
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	}
	_, _ = io.WriteString(w, b)
}

func newServer(t *testing.T) (*server, Online) {
	s := &server{files: map[string]string{}, status: map[string]int{}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, Online{Client: srv.Client(), Base: srv.URL}
}

func folderFiles(prefix string) map[string]string {
	return map[string]string{prefix + "release-manifest": "m", prefix + "release-manifest.sig": "ms",
		prefix + "release-timestamp": "t", prefix + "release-timestamp.sig": "ts", prefix + "program": "p"}
}

func TestOnline(t *testing.T) {
	s, o := newServer(t)
	s.files = folderFiles("/latest/download/")
	in, err := o.Signed(context.Background())
	if err != nil || string(in.Manifest) != "m" || string(in.ManifestSig) != "ms" || string(in.Timestamp) != "t" ||
		string(in.TimestampSig) != "ts" {
		t.Fatalf("%+v %v", in, err)
	}
	for _, sent := range s.sent {
		if sent != "mirror  " {
			t.Errorf("the request sent %q", sent)
		}
	}
	if !strings.HasSuffix(o.String(), "/latest/download/") {
		t.Errorf("String %s", o)
	}
	// A missing timestamp, or a missing signature of it, makes the freshness unknown, not the fetch fail.
	delete(s.files, "/latest/download/release-timestamp.sig")
	if in, err := o.Signed(context.Background()); err != nil || in.Timestamp != nil {
		t.Errorf("no timestamp signature: %+v %v", in, err)
	}
	delete(s.files, "/latest/download/release-timestamp")
	if in, err := o.Signed(context.Background()); err != nil || in.Timestamp != nil {
		t.Errorf("no timestamp: %+v %v", in, err)
	}
}

func TestOnlineTag(t *testing.T) {
	s, o := newServer(t)
	o.Tag = "v0.4.2"
	s.files = folderFiles("/download/v0.4.2/")
	in, err := o.Signed(context.Background())
	if err != nil || string(in.Manifest) != "m" || in.Timestamp != nil {
		t.Fatalf("%+v %v", in, err)
	}
	if !strings.HasSuffix(o.String(), "/download/v0.4.2/") {
		t.Errorf("String %s", o)
	}
	o.Tag = "../x"
	if _, err := o.Signed(context.Background()); err == nil {
		t.Error("a tag that is not a version")
	}
	if _, err := o.Open(context.Background(), "program", 1); err == nil {
		t.Error("Open with a tag that is not a version")
	}
	if o.String() != o.Base {
		t.Errorf("String %s", o)
	}
}

func TestOnlineFails(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(*server){
		"no manifest":         func(s *server) { delete(s.files, "/latest/download/release-manifest") },
		"no signature":        func(s *server) { delete(s.files, "/latest/download/release-manifest.sig") },
		"server error":        func(s *server) { s.status["/latest/download/release-manifest"] = 500 },
		"timestamp error":     func(s *server) { s.status["/latest/download/release-timestamp"] = 500 },
		"timestamp sig error": func(s *server) { s.status["/latest/download/release-timestamp.sig"] = 500 },
		"manifest too large":  func(s *server) { s.files["/latest/download/release-manifest"] = big(release.MaxManifest) },
		"signature too large": func(s *server) { s.files["/latest/download/release-manifest.sig"] = big(release.MaxSignature) },
		"timestamp too large": func(s *server) { s.files["/latest/download/release-timestamp"] = big(release.MaxTimestamp) },
	} {
		s, o := newServer(t)
		s.files = folderFiles("/latest/download/")
		change(s)
		if _, err := o.Signed(ctx); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	s, o := newServer(t)
	s.files["/latest/download/chunked"] = "12345"
	r, err := o.Open(ctx, "chunked", 3)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := readLimited(r, "chunked", 3); err == nil {
		t.Error("a body without a length above the limit")
	}
	if _, err := (Online{Client: failing{}, Base: "https://example.invalid"}).Signed(ctx); err == nil {
		t.Error("a client that fails")
	}
	if _, err := (Online{Client: failing{}, Base: "::"}).Signed(ctx); err == nil {
		t.Error("a base that is no URL")
	}
}

func big(limit int) string { return strings.Repeat("a", limit+1) }

type failing struct{}

func (failing) Do(*http.Request) (*http.Response, error) { return nil, errors.New("down") }

func TestNewClient(t *testing.T) {
	if c, err := NewClient(); err != nil || c == nil {
		t.Fatal(err)
	}
}

func TestFolder(t *testing.T) {
	dir := t.TempDir()
	for name, b := range folderFiles("") {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := Folder{Dir: dir}
	ctx := context.Background()
	in, err := f.Signed(ctx)
	if err != nil || string(in.Manifest) != "m" || string(in.TimestampSig) != "ts" || f.String() != dir {
		t.Fatalf("%+v %v", in, err)
	}
}

func TestFolderRefuses(t *testing.T) {
	dir := t.TempDir()
	for name, b := range folderFiles("") {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := Folder{Dir: dir}
	ctx := context.Background()
	for _, name := range []string{"../x", "a/b", ""} {
		if _, err := f.Open(ctx, name, 10); err == nil {
			t.Errorf("%q opened", name)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Open(ctx, "sub", 10); err == nil {
		t.Error("a folder opened as a file")
	}
	if err := os.Remove(filepath.Join(dir, "release-manifest.sig")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Signed(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("no signature: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release-manifest"), []byte(big(release.MaxManifest)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Signed(ctx); err == nil {
		t.Error("a manifest above the limit")
	}
	if _, err := (Folder{Dir: filepath.Join(dir, "release-timestamp")}).Signed(ctx); err == nil {
		t.Error("a file as the folder")
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("broken") }

func TestReadLimitedError(t *testing.T) {
	if _, err := readLimited(brokenReader{}, "x", 10); err == nil {
		t.Error("a read error passed")
	}
}
