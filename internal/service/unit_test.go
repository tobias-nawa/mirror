// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

func TestTokenOutcomes(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) {
		s.Mirrors["open"] = &config.Mirror{Type: "pypi", Upstream: "https://pypi.example/", PullWithoutToken: true}
	})
	tests := []struct {
		name, path, token string
		status            int
		code              string
	}{
		{"no token", "/pypi/main/root", "", http.StatusUnauthorized, ""},
		{"unknown token", "/pypi/main/root", "unknown", http.StatusUnauthorized, ""},
		{"other mirror", "/pypi/main/root", denyToken, http.StatusForbidden, ""},
		{"check fails", "/pypi/main/root", failToken, http.StatusForbidden, codeAuthUnavailable},
		{"no token id", "/pypi/main/root", "noid", http.StatusForbidden, codeAuthUnavailable},
		{"valid", "/pypi/main/root", goodToken, http.StatusOK, ""},
		{"anonymous mirror", "/pypi/open/root", "", http.StatusOK, ""},
		{"token on anonymous mirror", "/pypi/open/root", goodToken, http.StatusForbidden, ""},
		{"unknown mirror", "/pypi/none/root", goodToken, http.StatusNotFound, ecosystem.CodeNotFound},
		{"unknown mirror without token", "/pypi/none/root", "", http.StatusUnauthorized, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, body := e.do(http.MethodGet, tt.path, tt.token)
			wantStatus(t, status, body, tt.status, tt.code)
		})
	}
	e.auth.mayFail = true
	status, body := e.do(http.MethodGet, "/pypi/main/root", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeAuthUnavailable)
}

func TestAnonymousPullNamesAddress(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) { s.Mirrors["main"].PullWithoutToken = true })
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "a"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", "")
	wantStatus(t, status, body, http.StatusOK, "")
	x := e.entries()[1]
	if !strings.HasPrefix(x.Actor, "address:") || x.Address == "" {
		t.Errorf("entry = %+v, want the client address", x)
	}
	// Without the address the core cannot name the caller, so it refuses.
	_, ans, ok := e.core.identify(context.Background(), ecosystem.Pull{Mirror: "main"}, e.core.state.Load().mirrors["main"])
	if ok || ans.Outcome != ecosystem.OutcomeUnauthenticated {
		t.Errorf("identify without an address = %+v, %v", ans, ok)
	}
}

// TestPullFromZonedAddress serves a link-local client: the zone names an interface of this host, and the audit log
// refuses an address with a zone, so the core drops it.
func TestPullFromZonedAddress(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) { s.Mirrors["main"].PullWithoutToken = true })
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "a"},
		{name: "b.tar.gz", content: "b"}}})
	zoned := netip.MustParseAddr("fe80::1%eth0")
	for _, c := range []struct{ file, token string }{{"a.tar.gz", ""}, {"b.tar.gz", goodToken}} {
		p := ecosystem.Pull{Mirror: "main", Method: http.MethodGet, Path: "file/demo@1.0/" + c.file}
		status, body := sendFrom(t, e.core, e.adapter, p, c.token, zoned)
		wantStatus(t, status, body, http.StatusOK, "")
	}
	served := 0
	for _, x := range e.entries() {
		if x.Kind != string(audit.PackageFirstDownload) {
			continue
		}
		served++
		if x.Address != "fe80::1" {
			t.Errorf("entry %s %s names the address %q, want fe80::1", x.Kind, x.File, x.Address)
		}
	}
	if served != 2 {
		t.Errorf("first-download entries = %d, want 2", served)
	}
}

func TestNew(t *testing.T) {
	st, bs, _ := openStores(t)
	log, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	base := func() Options {
		s := config.Defaults()
		s.Repository.PublicURL = "https://mirror.example"
		s.Mirrors["main"] = &config.Mirror{Type: "npm", Upstream: "https://registry.example/"}
		return Options{Settings: s, Store: st, Blobs: bs, Audit: log, Auth: &fakeAuth{},
			Upstreams: map[string]Doer{"main": http.DefaultClient}}
	}
	if _, err := New(base()); err != nil {
		t.Fatalf("New: %v", err)
	}
	tests := []struct {
		name   string
		change func(*Options)
	}{
		{"no settings", func(o *Options) { o.Settings = nil }},
		{"no auth", func(o *Options) { o.Auth = nil }},
		{"no client", func(o *Options) { o.Upstreams = nil }},
		{"unknown type", func(o *Options) { o.Settings.Mirrors["main"].Type = "apt" }},
		{"bad upstream", func(o *Options) { o.Settings.Mirrors["main"].Upstream = "ftp://x/" }},
		{"user info", func(o *Options) { o.Settings.Mirrors["main"].Upstream = "https://u:p@x/" }},
		{"no repository URL", func(o *Options) { o.Settings.Repository.PublicURL, o.Settings.TLS.Names = "", nil }},
		{"policy does not merge", func(o *Options) {
			o.Settings.Mirrors["main"].Policy.Deny = []config.Rule{{Package: "Bad Name!"}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := base()
			tt.change(&o)
			if _, err := New(o); err == nil {
				t.Error("New passed")
			}
		})
	}
}

// TestCheckPolicies: the check of `mirror config check` finds what stops the start in the policy of each mirror,
// names the mirrors in order, and passes a file that starts.
func TestCheckPolicies(t *testing.T) {
	s := config.Defaults()
	s.Mirrors["b-go"] = &config.Mirror{Type: "go"}
	s.Mirrors["b-go"].Policy.Deny = []config.Rule{{Package: "github.com/!burnt!sushi/toml", Reason: "r"}}
	s.Mirrors["a-apt"] = &config.Mirror{Type: "apt"}
	s.Mirrors["c-npm"] = &config.Mirror{Type: "npm"}
	s.Mirrors["c-npm"].Policy.Allow = []config.Rule{{Package: "left-pad", Reason: "r"}}
	err := CheckPolicies(s)
	if err == nil || !strings.HasPrefix(err.Error(), "mirror a-apt: mirror has no adapter") ||
		!strings.Contains(err.Error(), "\nmirror b-go: the policy does not merge") || strings.Contains(err.Error(), "c-npm") {
		t.Errorf("CheckPolicies: %v", err)
	}
	delete(s.Mirrors, "a-apt")
	delete(s.Mirrors, "b-go")
	if err := CheckPolicies(s); err != nil {
		t.Errorf("a file that starts: %v", err)
	}
}

func TestMirrorLayers(t *testing.T) {
	yes := true
	until := config.DryRunEnd{Time: testNow.Add(time.Hour)}
	cooldown := time.Hour
	s := config.Defaults()
	s.Repository.PublicURL = "https://mirror.example"
	s.Exemptions = []config.Exemption{{Mirror: "main", Package: "demo", Version: "1.0.0", Owner: "ops", Reason: "r",
		Expires: testNow.Add(time.Hour)}, {Mirror: "other", Package: "x"}}
	s.Mirrors["main"] = &config.Mirror{Type: "npm", Upstream: "https://registry.example",
		Policy: config.Policy{DryRun: &yes, DryRunUntil: &until, InstallScripts: "block",
			ExternalSources: "allow", ExternalSourcesReason: "r", ExternalSourcesOwner: "ops",
			Allow: []config.Rule{{Package: "demo", Version: "1.0.0", Reason: "r"}}},
		Packages: map[string]*config.Policy{"demo": {Cooldown: &cooldown}, "nil": nil}}
	s.Types["npm"] = &config.TypeSettings{PrivateNamespaces: []string{"@corp/*", "BAD NAME"},
		Policy: config.Policy{InstallScripts: "flag"}}
	m, err := buildMirror(s, "main", s.Mirrors["main"], http.DefaultClient)
	if err == nil {
		t.Fatalf("a private namespace the rule refuses passed: %+v", m)
	}
	s.Types["npm"].PrivateNamespaces = []string{"@corp/*", "solo"}
	m, err = buildMirror(s, "main", s.Mirrors["main"], http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if m.upstream.String() != "https://registry.example/" {
		t.Errorf("upstream = %s", m.upstream)
	}
	for pkg, want := range map[string]bool{"@corp/a": true, "solo": true, "@corpx/a": false, "solo2": false} {
		if got := m.inPrivateNamespace(pkg); got != want {
			t.Errorf("inPrivateNamespace(%s) = %v", pkg, got)
		}
	}
	if scripts("flag") != policy.ScriptsFlag || scripts("") != policy.ScriptsUnset {
		t.Error("scripts")
	}
	if g := grants(s.Exemptions, "main"); len(g) != 1 || g[0].Owner != "ops" {
		t.Errorf("grants = %+v", g)
	}
	if d := dryRun(config.Policy{}); d != nil {
		t.Errorf("dryRun = %+v", d)
	}
	if got := normalizeNamespaces([]string{"Bad Name", "ok"}, policy.NormalizeNPM); len(got) != 1 {
		t.Errorf("normalizeNamespaces = %q", got)
	}
}

// joined is a context that reports when a caller waits on it, which fs.do does only after it joined a flight.
type joined struct {
	context.Context
	waiting chan struct{}
}

func (j joined) Done() <-chan struct{} {
	j.waiting <- struct{}{}
	return j.Context.Done()
}

func TestFlights(t *testing.T) {
	fs := newFlights(Limits{FileTimeout: time.Minute, DownloadGrace: time.Minute, MaxDownloads: 4})
	release := make(chan struct{})
	started := make(chan struct{})
	var runs atomic.Int32
	fn := func(ctx context.Context) outcome {
		if runs.Add(1) == 1 {
			close(started)
		}
		<-release
		return outcome{fail: &failure{code: "done"}}
	}
	results := make(chan outcome, 3)
	go func() { results <- fs.do(context.Background(), "k", fn) }()
	<-started
	waiting := make(chan struct{}, 2)
	for range 2 {
		go func() { results <- fs.do(joined{context.Background(), waiting}, "k", fn) }()
	}
	<-waiting
	<-waiting
	// A caller whose context ends stops waiting; the download goes on for the others.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if out := fs.do(ctx, "k", fn); out.fail.code != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("canceled caller got %+v", out.fail)
	}
	close(release)
	for range 3 {
		if out := <-results; out.fail.code != "done" {
			t.Errorf("outcome = %+v", out.fail)
		}
	}
	if runs.Load() != 1 {
		t.Errorf("fn ran %d times, want 1", runs.Load())
	}
	out := fs.do(context.Background(), "p", func(context.Context) outcome { panic("boom") })
	if out.fail == nil || out.fail.code != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("panic gave %+v", out)
	}
	fs = newFlights(Limits{FileTimeout: time.Millisecond, DownloadGrace: time.Minute, MaxDownloads: 4})
	out = fs.do(context.Background(), "t", func(ctx context.Context) outcome {
		<-ctx.Done()
		return fail("timeout", "")
	})
	if out.fail.code != "timeout" {
		t.Errorf("time limit gave %+v", out.fail)
	}
}

func TestResolve(t *testing.T) {
	base, _ := url.Parse("https://up.example/root/")
	tests := []struct {
		source, want string
	}{
		{"doc/a", "https://up.example/root/doc/a"},
		{"/abs", "https://up.example/abs"},
		{"https://files.example/x#frag", "https://files.example/x"},
		{"http://files.example/x", "http://files.example/x"},
		{"", ""},
		{strings.Repeat("a", maxSourceLen+1), ""},
		{"ftp://files.example/x", ""},
		{"https://" + "user:pw" + "@" + "files.example/x", ""},
		{"//other.example/x", ""},
		{"https:opaque", ""},
		{"%zz", ""},
	}
	for _, tt := range tests {
		u, err := resolve(base, tt.source)
		got := ""
		if err == nil {
			got = u.String()
		}
		if got != tt.want {
			t.Errorf("resolve(%q) = %q, %v; want %q", tt.source, got, err, tt.want)
		}
	}
}

func FuzzResolve(f *testing.F) {
	for _, s := range []string{"doc/a", "https://x.example/a#b", "//h/p", "http://u@h/", "../../x", "\x00"} {
		f.Add(s)
	}
	base, _ := url.Parse("https://up.example/root/")
	f.Fuzz(func(t *testing.T, source string) {
		u, err := resolve(base, source)
		if err != nil {
			return
		}
		if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Fragment != "" {
			t.Fatalf("resolve(%q) = %s", source, u)
		}
	})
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

func TestReason(t *testing.T) {
	codes := []policy.Code{policy.CodePublishTimeMissing, policy.CodePrivateNamespace, policy.CodeDenyList,
		policy.CodeMalware, policy.CodeFeedUnavailable, policy.CodeHashMissing, policy.CodeHashMismatch,
		policy.CodeInstallScript, policy.CodeExternalSource, policy.CodePolicyUnavailable}
	seen := map[string]bool{}
	for _, c := range codes {
		r := reason(subject{file: "f"}, policy.Decision{Code: c}, testNow)
		if r == "" || seen[r] && c != policy.CodePolicyUnavailable {
			t.Errorf("reason(%s) = %q", c, r)
		}
		seen[r] = true
	}
	for d, want := range map[time.Duration]string{
		-time.Minute: "0 minutes", time.Minute: "1 minute", 90 * time.Minute: "1 hour", 49 * time.Hour: "2 days",
	} {
		if got := span(d); got != want {
			t.Errorf("span(%v) = %q, want %q", d, got, want)
		}
	}
}

// TestPingAndDigest: a ping passes for a pull token that works and for no other, also on a mirror that serves pulls
// without a token, and a served file names the digest the core checked.
func TestPingAndDigest(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) { s.Mirrors["main"].PullWithoutToken = true })
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "a"}}})
	for token, want := range map[string]ecosystem.Outcome{goodToken: ecosystem.OutcomeServe, denyToken: ecosystem.OutcomeServe,
		"": ecosystem.OutcomeUnauthenticated, "unknown": ecosystem.OutcomeUnauthenticated} {
		p := ecosystem.Pull{Adapter: e.adapter, Method: http.MethodGet, Ping: true}
		if token != "" {
			p.Token = ecosystem.NewToken(token)
		}
		ctx := WithClientAddress(context.Background(), netip.MustParseAddr("127.0.0.1"))
		if ans := e.core.Serve(ctx, p); ans.Outcome != want || want == ecosystem.OutcomeServe && ans.Length != 0 {
			t.Errorf("ping with %q: %+v", token, ans)
		}
	}
	ctx := WithClientAddress(context.Background(), netip.MustParseAddr("127.0.0.1"))
	ans := e.core.Serve(ctx, ecosystem.Pull{Adapter: e.adapter, Mirror: "main", Method: http.MethodGet,
		Path: "file/demo@1.0/a.tar.gz", Token: ecosystem.NewToken(goodToken)})
	if ans.Body != nil {
		_ = ans.Body.Close()
	}
	if sum := sha256.Sum256([]byte("a")); ans.Digest != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("digest %q", ans.Digest)
	}
}

// TestFetcherHead: Head keeps the headers of HeadHeaders with one bounded value and drops every other.
func TestFetcherHead(t *testing.T) {
	long := strings.Repeat("a", ecosystem.MaxHeadValue+1)
	f := fetcher{base: &url.URL{Scheme: "https", Host: "up.example", Path: "/"}, doer: doerFunc(
		func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodHead || r.Header.Get("Accept") != "application/x" {
				t.Errorf("request %s with Accept %q", r.Method, r.Header.Get("Accept"))
			}
			h := http.Header{"Content-Type": {"application/x"}, "Docker-Content-Digest": {"sha256:1", "sha256:2"},
				"Etag": {long}, "Last-Modified": {"Mon, 02 Jan 2026 03:04:05 GMT"}, "Set-Cookie": {"a=b"}}
			length := int64(7)
			if r.URL.Path == "/nolength" {
				length = -1
			}
			return &http.Response{StatusCode: http.StatusOK, Header: h, Body: http.NoBody, ContentLength: length}, nil
		})}
	h, err := f.Head(context.Background(), "v2/x/manifests/1", "application/x")
	want := ecosystem.HeadAnswer{ContentType: "application/x", LastModified: "Mon, 02 Jan 2026 03:04:05 GMT",
		ContentLength: 7}
	if err != nil || h != want {
		t.Errorf("Head = %+v, %v", h, err)
	}
	if h, err := f.Head(context.Background(), "nolength", "application/x"); err != nil || h.ContentLength != -1 {
		t.Errorf("Head without a length = %+v, %v", h, err)
	}
	if _, err := f.Head(context.Background(), "ftp://x/", ""); err == nil {
		t.Error("Head of an ftp URL passed")
	}
}

// MediaType takes a manifest that starts with "application/" as its own media type.
func (a *fakeAdapter) MediaType(manifest []byte) (string, error) {
	if !strings.HasPrefix(string(manifest), "application/") {
		return "", errors.New("no media type")
	}
	return string(manifest), nil
}

// plainAdapter hides the MediaType method of the adapter it wraps.
type plainAdapter struct{ ecosystem.Adapter }

// TestManifestType: a file of the form manifest gets the media type the adapter reads from its verified bytes, and
// is refused when it is too large, names none, or the adapter cannot name one.
func TestManifestType(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	const media = "application/vnd.oci.image.manifest.v1+json"
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "m", content: media},
		{name: "bad", content: "{}"}, {name: "json", content: "application/json"},
		{name: "big", content: strings.Repeat("a", ecosystem.MaxManifestSize+1)}}})
	ctx := WithClientAddress(context.Background(), netip.MustParseAddr("127.0.0.1"))
	tests := []struct {
		file    string
		adapter ecosystem.Adapter
		code    string
	}{
		{"m", e.adapter, ""},
		{"bad", e.adapter, codeDownloadInvalid},
		{"big", e.adapter, ecosystem.CodeSizeLimit},
		{"json", e.adapter, codeDownloadInvalid},
		{"m", plainAdapter{e.adapter}, codeDownloadInvalid},
	}
	for _, tt := range tests {
		ans := e.core.Serve(ctx, ecosystem.Pull{Adapter: tt.adapter, Mirror: "main", Method: http.MethodGet,
			Path: "file/demo@1.0/" + tt.file, Accept: ecosystem.FormManifest, Token: ecosystem.NewToken(goodToken)})
		if ans.Body != nil {
			_ = ans.Body.Close()
		}
		if ans.Code != tt.code || tt.code == "" && ans.ContentType != media {
			t.Errorf("%s with %T: code %q, Content-Type %q", tt.file, tt.adapter, ans.Code, ans.ContentType)
		}
	}
	// With every read slot taken, a request waits, and one whose context ends gets no manifest.
	for range cap(e.core.manifestReads) {
		e.core.manifestReads <- struct{}{}
	}
	// The file is in the cache already, so the request reaches the bound well within the time.
	done, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	ans := e.core.Serve(done, ecosystem.Pull{Adapter: e.adapter, Mirror: "main", Method: http.MethodHead,
		Path: "file/demo@1.0/m", Accept: ecosystem.FormManifest, Token: ecosystem.NewToken(goodToken)})
	if ans.Body != nil {
		_ = ans.Body.Close()
	}
	if ans.Outcome == ecosystem.OutcomeServe || !strings.Contains(ans.Message, "busy") {
		t.Errorf("a read past the bound: %+v", ans)
	}
}
