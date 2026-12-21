// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/metrics"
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

func TestMetricsPortAtStart(t *testing.T) {
	r := startServe(t, testConfig(t, t.TempDir(), "\n[metrics]\nenabled = true\n"), newFakeRegistry(t))
	resp, body := r.scrape(r.url("metrics", "/metrics"), r.metricsToken(auth.MetricsRead), "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "mirror_start_timestamp_seconds ") {
		t.Errorf("scrape = %d:\n%s", resp.StatusCode, body)
	}
	if strings.Contains(r.stderr.String(), "metrics.enabled is false") {
		t.Errorf("the log says the metrics port is off:\n%s", r.stderr)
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
