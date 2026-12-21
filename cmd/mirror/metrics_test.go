// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/metrics"
	"github.com/tobias-nawa/mirror/internal/server"
	"github.com/tobias-nawa/mirror/internal/service"
)

// metricsToken creates a machine API token with the scopes, as the operator on the host does.
func (r *running) metricsToken(scopes ...auth.Scope) string {
	r.t.Helper()
	operator := auth.LocalActor("test").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
	tk, err := r.n.accounts.CreateToken(context.Background(), operator, auth.TokenRequest{
		Kind: auth.APIToken, Name: "monitoring", Machine: true, Scopes: scopes})
	if err != nil {
		r.t.Fatal(err)
	}
	return tk.Secret.Reveal()
}

// scrape sends a GET of url with the token as bearer token and the Accept-Encoding header, and returns the answer
// with its body read; Go does not unpack the body when the request sets Accept-Encoding itself.
func (r *running) scrape(url, token, encoding string) (*http.Response, []byte) {
	r.t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept-Encoding", encoding)
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		r.t.Fatal(err)
	}
	return resp, b
}

// waitGauges waits until the sweep, which a reload that turns the port on starts at once, has read the numbers, and
// checks that the metrics port has a certificate source.
func (r *running) waitGauges() {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for r.n.gauges.Load() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if sources := r.n.tlsPorts.Load(); sources == nil || (*sources)["metrics"] == nil {
		r.t.Error("no certificate source of the metrics port after the reload")
	}
}

// sampleLine is a sample of the families that mirror writes: a name, labels from the fixed charset, and a number.
var sampleLine = regexp.MustCompile(`^mirror_[a-z0-9_]+(\{[a-z_]+="[A-Za-z0-9._+-]+"(,[a-z_]+="[A-Za-z0-9._+-]+")*\})? ` +
	`-?[0-9.e+]+$`)

func TestMetricsPortReload(t *testing.T) {
	r, path, write := reloadMirror(t, "")
	if r.portOpen("metrics") || !strings.Contains(r.stderr.String(), "port is off: metrics.enabled is false") {
		t.Fatalf("the metrics port is not off by default:\n%s", r.stderr)
	}
	write("\n[metrics]\nenabled = true\n")
	mustReload(t, path)
	r.waitGauges()
	url := r.url("metrics", "/metrics")
	token := r.metricsToken(auth.MetricsRead)

	resp, body := r.scrape(url, token, "identity")
	text := string(body)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != metrics.ContentType ||
		!strings.HasSuffix(text, "\n# EOF\n") {
		t.Fatalf("scrape = %d %q:\n%s", resp.StatusCode, resp.Header.Get("Content-Type"), text)
	}
	checkDocument(t, text)

	resp, body = r.scrape(url, token, "gzip")
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("no gzip: %v", resp.Header)
	}
	zr, err := gzip.NewReader(strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := io.ReadAll(zr); err != nil || !strings.HasSuffix(string(plain), "# EOF\n") {
		t.Errorf("gzip body: %v %q", err, plain)
	}

	checkRefusals(r, url, token)

	write("")
	mustReload(t, path, "--yes")
	if r.portOpen("metrics") {
		t.Error("the metrics port is open after the reload turned it off")
	}
	if sources := r.n.tlsPorts.Load(); (*sources)["metrics"] != nil || (*sources)["repository"] == nil {
		t.Errorf("certificate sources after the reload turned the port off: %v", *sources)
	}
}

// checkDocument checks the families of a scrape of a new node, the form of each sample, and the number of series.
func checkDocument(t *testing.T, text string) {
	t.Helper()
	for _, want := range []string{"mirror_build_info{version=", "mirror_ready 1", "mirror_cache_blobs 0",
		`mirror_check{check="feed",mirror_check="off"} 1`, `mirror_cluster_nodes{kind="voting",state="reachable"} 1`,
		`mirror_certificate_expiry_timestamp_seconds{certificate="ca"}`,
		`mirror_certificate_expiry_timestamp_seconds{certificate="metrics"}`,
		`mirror_alerts{kind="hash-mismatch",severity="critical",scope="cluster"} 0`, "mirror_tokens_expiring 0",
		"mirror_database_size_bytes ", "# UNIT mirror_feed_max_age_seconds seconds"} {
		if !strings.Contains(text, want) {
			t.Errorf("the document lacks %q", want)
		}
	}
	series := 0
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if strings.HasPrefix(line, "# ") {
			continue
		}
		series++
		if !sampleLine.MatchString(line) {
			t.Errorf("sample %q", line)
		}
	}
	// docs/concepts/12-alerts-and-metrics.md, "Cardinality".
	if series > 2000 {
		t.Errorf("%d series", series)
	}
}

// checkRefusals checks the answers to a scrape without a token, without the scope, and of another path.
func checkRefusals(r *running, url, token string) {
	t := r.t
	t.Helper()
	if resp, _ := r.scrape(url, "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a token: %d", resp.StatusCode)
	}
	if resp, _ := r.scrape(url, r.metricsToken(auth.StatusRead), ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("without the scope: %d", resp.StatusCode)
	}
	if resp, _ := r.scrape(r.url("metrics", "/"), token, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("another path: %d", resp.StatusCode)
	}
	if resp, _ := r.scrape(r.url("metrics", "/livez"), "", ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("health route: %d", resp.StatusCode)
	}
}

// TestMetricsPortAtStart: a node that starts with the port on, with a cache limit, a token that ends within 14
// days, and an active alert.
func TestMetricsPortAtStart(t *testing.T) {
	r := startServe(t, testConfig(t, t.TempDir(), "\n[metrics]\nenabled = true\n\n[cache]\nmax_size = \"50GB\"\n"),
		newFakeRegistry(t))
	operator := auth.LocalActor("test").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
	if _, err := r.n.accounts.CreateToken(context.Background(), operator, auth.TokenRequest{Kind: auth.APIToken,
		Name: "short", Machine: true, Scopes: []auth.Scope{auth.StatusRead}, Lifetime: 7 * 24 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := r.n.alerts.Raise(context.Background(), alerts.Event{Kind: "feed-update-failed",
		Subject: alerts.Subject{Type: "npm"}}); err != nil {
		t.Fatal(err)
	}
	if err := r.n.refreshGauges(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, body := r.scrape(r.url("metrics", "/metrics"), r.metricsToken(auth.MetricsRead), "")
	text := string(body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scrape = %d:\n%s", resp.StatusCode, body)
	}
	for _, want := range []string{"mirror_start_timestamp_seconds ", "mirror_cache_limit_bytes 50000000000\n",
		"mirror_tokens_expiring 1\n", `mirror_check{check="feed",mirror_check="warning"} 1`,
		`mirror_alerts{kind="feed-update-failed",severity="warning",scope="node"} 1`} {
		if !strings.Contains(text, want) {
			t.Errorf("the document lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(r.stderr.String(), "metrics.enabled is false") {
		t.Errorf("the log says the metrics port is off:\n%s", r.stderr)
	}
}

// gaugeNode is a node with a database and alerts, and without ports.
func gaugeNode(t *testing.T) *node {
	t.Helper()
	n := openNode(t)
	l, err := audit.New(context.Background(), n.st, n.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if n.alerts, err = alerts.New(alerts.Options{Store: n.st, Audit: l, Node: n.nodeID}); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestScrapeReadsNoDatabase: a scrape takes the numbers of the last read of the sweep and does not read the
// database; numbers that are too old or missing are not served.
func TestScrapeReadsNoDatabase(t *testing.T) {
	n := gaugeNode(t)
	ctx := context.Background()
	if _, err := n.collectMetrics(ctx); !errors.Is(err, errStale) {
		t.Errorf("before the first read: %v", err)
	}
	if err := n.refreshGauges(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := n.st.Close(); err != nil {
		t.Fatal(err)
	}
	fams, err := n.collectMetrics(ctx)
	if err != nil {
		t.Fatalf("a scrape after the database closed: %v", err)
	}
	names := map[string]bool{}
	for _, f := range fams {
		names[f.Name] = true
	}
	for _, want := range []string{"mirror_cache_blobs", "mirror_tokens_expiring", "mirror_alerts", "mirror_check",
		"mirror_database_size_bytes"} {
		if !names[want] {
			t.Errorf("no family %s", want)
		}
	}
	// The read fails, and the numbers grow old: the scrape answers 503.
	if err := n.refreshGauges(ctx, time.Now()); err == nil {
		t.Error("a read without a database")
	}
	old := *n.gauges.Load()
	old.at = time.Now().Add(-gaugeStale - time.Second)
	n.gauges.Store(&old)
	if _, err := n.collectMetrics(ctx); !errors.Is(err, errStale) {
		t.Errorf("old numbers: %v", err)
	}
	if got := n.certificateFamilies(); got != nil {
		t.Errorf("certificates of a node without a CA and ports: %v", got)
	}
}

// TestRefreshGaugesKeepsTheCacheUse: the use of the cache, which reads every blob, is read every cacheInterval,
// and a read that fails stores nothing.
func TestRefreshGaugesKeepsTheCacheUse(t *testing.T) {
	n := gaugeNode(t)
	ctx := context.Background()
	start := time.Now()
	if err := n.refreshGauges(ctx, start); err != nil {
		t.Fatal(err)
	}
	if err := n.refreshGauges(ctx, start.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if g := n.gauges.Load(); !g.cacheAt.Equal(start) || !g.at.Equal(start.Add(time.Minute)) {
		t.Errorf("a minute later: cache read at %v, numbers at %v", g.cacheAt, g.at)
	}
	if err := n.refreshGauges(ctx, start.Add(cacheInterval)); err != nil {
		t.Fatal(err)
	}
	if g := n.gauges.Load(); !g.cacheAt.Equal(start.Add(cacheInterval)) {
		t.Errorf("after cacheInterval: cache read at %v", g.cacheAt)
	}
	n.paths.database = filepath.Join(t.TempDir(), "none.db")
	if err := n.refreshGauges(ctx, start.Add(2*cacheInterval)); err != nil || n.gauges.Load().database != -1 {
		t.Errorf("without a database file: %v", err)
	}
}

// TestSweepGauges: the sweep reads the numbers while the port is on and drops them while it is off.
func TestSweepGauges(t *testing.T) {
	n := gaugeNode(t)
	ctx := context.Background()
	n.sweepGauges(ctx)
	if n.gauges.Load() != nil {
		t.Error("numbers while the port is off")
	}
	s := *n.settings()
	s.Metrics.Enabled = true
	n.live.Store(&s)
	n.sweepGauges(ctx)
	if n.gauges.Load() == nil {
		t.Fatal("no numbers while the port is on")
	}
	n.kickGauges()
	n.kickGauges() // the channel is nil: neither blocks
	if err := n.st.Close(); err != nil {
		t.Fatal(err)
	}
	n.sweepGauges(ctx)
}

// TestCertSources: the CA certificate is read without renewing, the certificate of the operator is fixed, and a
// port without TLS has no source.
func TestCertSources(t *testing.T) {
	r := startServe(t, testConfig(t, t.TempDir(), ""), newFakeRegistry(t))
	c := certSources{}
	c.add("repository", server.Config{TLS: server.TLSMirrorCA}, r.n.certs)
	c.add("user", server.Config{TLS: server.TLSOff}, r.n.certs)
	c.add("admin", server.Config{TLS: server.TLSCertificate, GetCertificate: r.n.certs.GetCertificate}, nil)
	c.add("metrics", server.Config{TLS: server.TLSMirrorCA}, nil)
	if len(c) != 2 || !c["repository"]().Equal(r.n.certs.NotAfter()) || !c["admin"]().Equal(r.n.certs.NotAfter()) {
		t.Errorf("sources = %v", c)
	}
}

func TestReadFamilies(t *testing.T) {
	if got := readFamilies(map[string]time.Time{"cobol": time.Unix(1, 0)}); got != nil {
		t.Errorf("a type outside the fixed set: %v", got)
	}
	got := readFamilies(map[string]time.Time{"npm": time.Unix(1700000000, 0), "cobol": time.Unix(1, 0)})
	if len(got) != 1 || len(got[0].Samples) != 1 || got[0].Samples[0].Labels[0].Value != "npm" ||
		got[0].Samples[0].Value != 1700000000 {
		t.Errorf("readFamilies = %+v", got)
	}
}

func TestRefusalOf(t *testing.T) {
	if got := refusalOf(errors.New("database file /secret/path is locked")); got.Status != http.StatusInternalServerError ||
		strings.Contains(got.Message, "secret") {
		t.Errorf("a plain error: %+v", got)
	}
	p := &service.Problem{Code: service.ProblemRateLimited, RetryAfter: 7, Detail: "wait"}
	if got := refusalOf(p); got.Status != http.StatusTooManyRequests || got.RetryAfter != 7 || got.Message != "wait" {
		t.Errorf("a problem: %+v", got)
	}
}

func TestLeafEnd(t *testing.T) {
	if got := leafEnd(&tls.Certificate{}); !got.IsZero() {
		t.Errorf("no certificate: %v", got)
	}
	if got := leafEnd(&tls.Certificate{Certificate: [][]byte{[]byte("not DER")}}); !got.IsZero() {
		t.Errorf("not DER: %v", got)
	}
	r := startServe(t, testConfig(t, t.TempDir(), ""), newFakeRegistry(t))
	c, err := r.n.certs.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	parsed := *c
	parsed.Leaf = nil
	if got := leafEnd(&parsed); got.IsZero() || !got.Equal(leafEnd(c)) {
		t.Errorf("parsed %v, leaf %v", got, leafEnd(c))
	}
}

func TestFixedOr(t *testing.T) {
	for in, want := range map[string]string{"1.0.0": "1.0.0", "go1.27.5": "go1.27.5", "": "unknown",
		"1.0 0": "unknown", "v\"1": "unknown", strings.Repeat("a", 65): "unknown"} {
		if got := fixedOr(in); got != want {
			t.Errorf("fixedOr(%q) = %q, want %q", in, got, want)
		}
	}
}
