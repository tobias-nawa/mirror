// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

func TestFileHostRefused(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{
		{name: "here.tar.gz", content: "a"},
		{name: "there.tar.gz", content: "b", host: "files.attacker.example"},
	}})
	status, body := e.get("meta/demo", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if !strings.Contains(body, "here.tar.gz") || strings.Contains(body, "there.tar.gz") {
		t.Errorf("body = %q, want the file on the upstream host only", body)
	}
	status, body = e.get("file/demo@1.0/there.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeFileHostRefused)
	if e.up.count("/files/demo/there.tar.gz") != 0 {
		t.Error("a file on a refused host was fetched")
	}
	x := e.entries()
	if last := x[len(x)-1]; last.Kind != "package.block" || last.Code != codeFileHostRefused ||
		strings.Contains(string(last.Details), "check") {
		t.Errorf("audit entry = %+v", last)
	}
	// A dry run serves what the cooldown blocks, never a file on a refused host.
	yes := true
	end := config.DryRunEnd{Time: testNow.Add(24 * time.Hour)}
	e = newEnv(t, "pypi", func(s *config.Settings) {
		s.Mirrors["main"].Policy.DryRun, s.Mirrors["main"].Policy.DryRunUntil = &yes, &end
	})
	e.publish("demo", ver{v: "1.0", published: young, files: []upFile{
		{name: "there.tar.gz", content: "b", host: "files.attacker.example"}}})
	status, body = e.get("file/demo@1.0/there.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeFileHostRefused)
}

func TestFileHostsAllowed(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) {
		s.Mirrors["main"].UpstreamFileHosts = []string{"files.example.com"}
	})
	e.adapter.hosts = map[string][]string{"127.0.0.1": {"declared.example"}}
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{
		{name: "listed.tar.gz", content: "a", host: "files.example.com"},
		{name: "declared.tar.gz", content: "b", host: "declared.example"},
		{name: "other.tar.gz", content: "c", host: "other.example"},
	}})
	for _, f := range []string{"listed.tar.gz", "declared.tar.gz"} {
		status, body := e.get("file/demo@1.0/"+f, goodToken)
		wantStatus(t, status, body, http.StatusOK, "")
	}
	status, body := e.get("file/demo@1.0/other.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeFileHostRefused)
}

func TestFileHostAllowedURLs(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) {
		s.Mirrors["main"].UpstreamFileHosts = []string{"files.example.com"}
	})
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter}
	up, err := url.Parse(e.up.URL)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]bool{
		"files/a":                                   true,
		e.up.URL + "/files/a":                       true,
		"https://files.example.com/a":               true,
		"https://FILES.example.com:443/a":           true,
		"http://files.example.com/a":                false,
		"https://files.example.com:8443/a":          false,
		"https://example.com/a":                     false,
		"https://" + up.Host + "/a":                 false,
		"http://" + up.Hostname() + ":1/a":          false,
		"ftp://files.example.com/a":                 false,
		"https://user" + "@files.example.com/a":     false,
		fmt.Sprintf("http://%s/a", up.Hostname()):   up.Port() == "80",
		"https://sub.files.example.com/a":           false,
		"https://files.example.com.attacker.test/a": false,
	}
	for source, want := range tests {
		if got := r.fileHostAllowed(source); got != want {
			t.Errorf("fileHostAllowed(%q) = %v, want %v", source, got, want)
		}
	}
	if port(&url.URL{Scheme: "http", Host: "a"}) != "80" || port(&url.URL{Scheme: "https", Host: "a"}) != "443" {
		t.Error("default ports")
	}
}

// stated returns the hashes the metadata states for f.
func stated(f upFile) []ecosystem.Hash {
	algs := f.hashes
	if len(algs) == 0 {
		algs = []string{algSHA512}
	}
	var out []ecosystem.Hash
	for _, alg := range algs {
		switch alg {
		case algSHA512:
			s := sha512.Sum512([]byte(f.content))
			out = append(out, ecosystem.Hash{Algorithm: alg, Value: hex.EncodeToString(s[:])})
		case algSHA256:
			s := sha256.Sum256([]byte(f.content))
			out = append(out, ecosystem.Hash{Algorithm: alg, Value: hex.EncodeToString(s[:])})
		case "other":
			out = append(out, ecosystem.Hash{Algorithm: "md5", Value: "00"})
		}
	}
	return out
}

// TestFileAccept: the core fetches a file with the Accept header the adapter names for it, as a registry needs for
// an OCI image index by digest.
func TestFileAccept(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{
		{name: "index", content: "i", accept: "application/vnd.oci.image.index.v1+json"}}})
	status, body := e.get("file/demo@1.0/index", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
}

// doerFunc is a Doer from a function.
type doerFunc func(*http.Request) (*http.Response, error)

func (d doerFunc) Do(r *http.Request) (*http.Response, error) { return d(r) }

func TestFetcher(t *testing.T) {
	up := newUpstream(t)
	modified := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	up.set("/root/a", upDoc{body: []byte("a"), modTime: modified})
	up.set("/root/plain", upDoc{body: []byte("p")})
	up.set("/root/gone", upDoc{status: http.StatusGone})
	base, _ := url.Parse(up.URL + "/root/")
	f := fetcher{base: base, doer: up.Client()}
	ctx := context.Background()
	if got, err := f.ModTime(ctx, "a"); err != nil || !got.Equal(modified) {
		t.Errorf("ModTime = %v, %v", got, err)
	}
	if got, err := f.ModTime(ctx, "plain"); err != nil || !got.IsZero() {
		t.Errorf("ModTime without a header = %v, %v", got, err)
	}
	if _, err := f.ModTime(ctx, "gone"); !errors.Is(err, ecosystem.ErrNotFound) {
		t.Errorf("ModTime of a gone source: %v", err)
	}
	if _, err := f.Get(ctx, "ftp://x/", ""); err == nil {
		t.Error("Get of an ftp URL passed")
	}
	if _, err := f.Get(ctx, "a\x7f", ""); err == nil {
		t.Error("Get of a source with a control character passed")
	}
	tests := []struct {
		err  error
		code string
	}{
		{&upstream.TooLargeError{Limit: 1}, ecosystem.CodeSizeLimit},
		{context.DeadlineExceeded, ecosystem.CodeUpstreamUnavailable},
		{errors.New("refused"), ecosystem.CodeUpstreamUnavailable},
		{ecosystem.Errorf("custom", "x"), "custom"},
	}
	for _, tt := range tests {
		f := fetcher{base: base, doer: doerFunc(func(*http.Request) (*http.Response, error) { return nil, tt.err })}
		_, err := f.Get(ctx, "a", "")
		var ee *ecosystem.Error
		if !errors.As(err, &ee) || ee.Code != tt.code {
			t.Errorf("Get with %v = %v, want code %s", tt.err, err, tt.code)
		}
	}
}

func gzipped(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

// TestFetcherDecoded: GetDecoded returns the content of a plain or gzip index within the limit, and an error with
// a code for any other.
func TestFetcherDecoded(t *testing.T) {
	up := newUpstream(t)
	up.set("/root/list.gz", upDoc{body: gzipped([]byte("<metadata/>"))})
	up.set("/root/list", upDoc{body: []byte("<metadata/>")})
	up.set("/root/bomb.gz", upDoc{body: gzipped(make([]byte, 1<<20))})
	up.set("/root/broken.gz", upDoc{body: []byte("not gzip at all")})
	up.set("/root/cut.gz", upDoc{body: gzipped([]byte("<metadata/>"))[:15]})
	base, _ := url.Parse(up.URL + "/root/")
	f := fetcher{base: base, doer: up.Client()}
	ctx := context.Background()
	for src, enc := range map[string]string{"list.gz": "gzip", "list": "plain"} {
		r, err := f.GetDecoded(ctx, src, enc, 11)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		b, err := io.ReadAll(r)
		if err != nil || string(b) != "<metadata/>" || r.Close() != nil {
			t.Errorf("%s = %q, %v", src, b, err)
		}
	}
	tests := []struct {
		src, enc, code, msg string
	}{
		{"list", "plain", ecosystem.CodeSizeLimit, ""},
		{"bomb.gz", "gzip", ecosystem.CodeSizeLimit, ""},
		{"broken.gz", "gzip", ecosystem.CodeUpstreamUnavailable, "the compressed index cannot be read"},
		{"cut.gz", "gzip", ecosystem.CodeUpstreamUnavailable, ""},
		{"list.zst", "zstd", ecosystem.CodeFormatUnsupported, "with zstd"},
		{"list.xz", "xz", ecosystem.CodeFormatUnsupported, "with xz"},
		{"list.lz4", "lz4", ecosystem.CodeFormatUnsupported, "a format"},
	}
	for _, tt := range tests {
		err := readDecoded(f, tt.src, tt.enc, 10)
		var ee *ecosystem.Error
		if !errors.As(err, &ee) || ee.Code != tt.code || !strings.Contains(ee.Msg, tt.msg) {
			t.Errorf("%s: %v, want code %s", tt.src, err, tt.code)
		}
	}
	if err := readDecoded(f, "missing.gz", "gzip", 10); !errors.Is(err, ecosystem.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
	checkDecodedTimeout(t, base)
	// A failure of the upstream while the body is read keeps its code.
	for read, code := range map[error]string{&upstream.TooLargeError{Limit: 1}: ecosystem.CodeSizeLimit,
		errors.New("reset"): ecosystem.CodeUpstreamUnavailable} {
		f := fetcher{base: base, doer: doerFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, ContentLength: -1, Header: http.Header{},
				Body: io.NopCloser(io.MultiReader(strings.NewReader("ab"), iotest.ErrReader(read)))}, nil
		})}
		var ee *ecosystem.Error
		if err := readDecoded(f, "x", "plain", 10); !errors.As(err, &ee) || ee.Code != code {
			t.Errorf("read error %v: %v, want code %s", read, err, code)
		}
	}
}

// checkDecodedTimeout checks that the metadata timeout ends a decoded fetch. The upstream sends a part of the body
// and then waits until the request ends, so only the timeout can end the read.
func checkDecodedTimeout(t *testing.T, base *url.URL) {
	t.Helper()
	stalled := doerFunc(func(req *http.Request) (*http.Response, error) {
		part := bytes.NewReader(gzipped([]byte("<metadata>"))[:12])
		return &http.Response{StatusCode: http.StatusOK, ContentLength: -1, Header: http.Header{},
			Body: io.NopCloser(io.MultiReader(part, stallReader{req}))}, nil
	})
	for _, enc := range []string{"gzip", "plain"} {
		short := fetcher{base: base, doer: stalled, timeout: 20 * time.Millisecond}
		if err := readDecoded(short, "list.gz", enc, 100); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: a read past the metadata timeout: %v", enc, err)
		}
	}
}

// stallReader blocks until the request ends, and then fails with its error.
type stallReader struct{ req *http.Request }

func (s stallReader) Read([]byte) (int, error) {
	<-s.req.Context().Done()
	return 0, context.Cause(s.req.Context())
}

// readDecoded reads src through GetDecoded and returns the first error.
func readDecoded(f fetcher, src, enc string, max int64) error {
	r, err := f.GetDecoded(context.Background(), src, enc, max)
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = io.ReadAll(r)
	return err
}
