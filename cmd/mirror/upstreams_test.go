// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/certs"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/server"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

func TestUpstreamClient(t *testing.T) {
	ca, err := certs.LoadOrCreate(filepath.Join(t.TempDir(), "ca"), []string{"localhost"}, certs.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ads, err := newAdapters(nil)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		mirror  config.Mirror
		wantErr string
	}{
		{name: "npm", mirror: config.Mirror{Type: "npm", Upstream: "https://registry.npmjs.org/"}},
		{name: "pypi with its file host", mirror: config.Mirror{Type: "pypi", Upstream: "https://pypi.org/simple/"}},
		{name: "file hosts named twice and the upstream", mirror: config.Mirror{Type: "pypi",
			Upstream:          "https://pypi.org/simple/",
			UpstreamFileHosts: []string{"files.pythonhosted.org", "pypi.org", "cdn.example"}}},
		{name: "port", mirror: config.Mirror{Type: "npm", Upstream: "https://registry.example:8443/"}},
		{name: "token servers", mirror: config.Mirror{Type: "oci", Upstream: "https://r.example/",
			UpstreamTokenServers: []string{"Auth.example", "r.example"}}},
		{name: "private host with its CA", mirror: config.Mirror{Type: "npm", Upstream: "https://npm.corp.example/",
			UpstreamPrivateHost: "npm.corp.example", UpstreamCAFile: ca.CertPath()}},
		{name: "plain HTTP", mirror: config.Mirror{Type: "npm", Upstream: "http://npm.corp.example/",
			UpstreamPrivateHost: "npm.corp.example", UpstreamPlainHTTP: true}},
		{name: "plain HTTP to a public host", mirror: config.Mirror{Type: "npm", Upstream: "http://npm.example/"},
			wantErr: "plain HTTP"},
		{name: "port zero", mirror: config.Mirror{Type: "npm", Upstream: "https://npm.example:0/"},
			wantErr: "not a port number"},
		{name: "no host", mirror: config.Mirror{Type: "npm", Upstream: "https:///x"}, wantErr: "with a host"},
		{name: "missing CA file", mirror: config.Mirror{Type: "npm", Upstream: "https://npm.corp.example/",
			UpstreamPrivateHost: "npm.corp.example", UpstreamCAFile: filepath.Join(t.TempDir(), "none.pem")},
			wantErr: "upstream_ca_file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := config.Defaults()
			s.Mirrors["m"] = &tt.mirror
			doers, err := upstreamClients(s, ads)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			c := doers["m"].(*upstream.Client)
			// A host that is no target is refused before any connection, so the test reaches no network.
			_, err = c.Get(context.Background(), "https://elsewhere.example/x")
			var refused *upstream.RefusedError
			if !errors.As(err, &refused) {
				t.Errorf("a request to another host: %v, want a refusal", err)
			}
		})
	}
}

func TestMaxArtifactSize(t *testing.T) {
	size := func(v config.Size) *config.Size { return &v }
	s := config.Defaults()
	mc := &config.Mirror{Type: "npm"}
	if got := maxArtifactSize(s, mc); got != 500_000_000 {
		t.Errorf("built-in value of npm = %d", got)
	}
	s.Cache.MaxArtifactSize = size(3)
	if got := maxArtifactSize(s, mc); got != 3 {
		t.Errorf("global level = %d", got)
	}
	s.Types["npm"].Cache.MaxArtifactSize = size(2)
	if got := maxArtifactSize(s, mc); got != 2 {
		t.Errorf("type level = %d", got)
	}
	mc.Cache.MaxArtifactSize = size(1)
	if got := maxArtifactSize(s, mc); got != 1 {
		t.Errorf("mirror level = %d", got)
	}
}

// listLimiter records the limit that limitLists sets.
type listLimiter struct {
	ecosystem.Adapter
	typ string
	n   int64
}

func (l *listLimiter) Type() string            { return l.typ }
func (l *listLimiter) SetMaxListBytes(n int64) { l.n = n }

func TestLimitLists(t *testing.T) {
	s, err := config.Load("m.toml", []byte("version = 1\n[types.rpm]\nmax_list_bytes = \"20MiB\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	rpm, apt := &listLimiter{typ: "rpm"}, &listLimiter{typ: "apt"}
	limitLists([]ecosystem.Adapter{rpm, apt, &listLimiter{typ: "npm"}}, s)
	if rpm.n != 20<<20 || apt.n != int64(config.DefaultMaxListBytes) {
		t.Errorf("rpm = %d, apt = %d", rpm.n, apt.n)
	}
	limitLists([]ecosystem.Adapter{rpm}, config.Defaults())
	if rpm.n != int64(config.DefaultMaxListBytes) {
		t.Errorf("after a reload without the key: %d", rpm.n)
	}
}

func TestPortConfig(t *testing.T) {
	n := &node{}
	l := config.Listener{Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: 6477}
	for _, tt := range []struct {
		name    string
		edit    func(*config.Listener)
		want    server.TLSMode
		wantErr string
	}{
		{"proxy", func(l *config.Listener) {
			l.TLS, l.TrustedProxies = config.TLSProxy, []netip.Prefix{netip.MustParsePrefix("192.0.2.5/32")}
		}, server.TLSProxy, ""},
		{"off", func(l *config.Listener) { l.TLS = config.TLSOff }, server.TLSOff, ""},
		{"unknown mode", func(l *config.Listener) { l.TLS = "auto" }, "", "not a TLS mode"},
		{"port out of range", func(l *config.Listener) { l.Port = 70000 }, "", "not a port number"},
		{"certificate is a folder", func(l *config.Listener) {
			l.TLS, l.TLSCertFile, l.TLSKeyFile = config.TLSCertificate, t.TempDir(), "none.key"
		}, "", "not a regular file"},
		{"missing certificate", func(l *config.Listener) {
			l.TLS, l.TLSCertFile, l.TLSKeyFile = config.TLSCertificate, "none.crt", "none.key"
		}, "", "tls_cert_file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := l
			tt.edit(&c)
			got, err := portConfig("repository", c, true, n.certs)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got.TLS != tt.want {
				t.Errorf("tls %q, %v; want %q", got.TLS, err, tt.want)
			}
		})
	}
}

func TestOperatorCertificate(t *testing.T) {
	newCA := func() string {
		dir := filepath.Join(t.TempDir(), "ca")
		if _, err := certs.LoadOrCreate(dir, []string{"localhost", "127.0.0.1", "::1"}, certs.Options{}); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	one, two := newCA(), newCA()
	big := filepath.Join(t.TempDir(), "big.crt")
	writeAt(t, big, strings.Repeat("x", config.MaxCertFile+1))
	tests := []struct {
		name, cert, key, want string
	}{
		{"pair", filepath.Join(one, "ca-issuer.crt"), filepath.Join(one, "ca.key"), ""},
		{"key of another certificate", filepath.Join(one, "ca-issuer.crt"), filepath.Join(two, "ca.key"), "private key"},
		{"missing key", filepath.Join(one, "ca-issuer.crt"), filepath.Join(one, "none.key"), "none.key: the file does not exist"},
		{"certificate too large", big, filepath.Join(one, "ca.key"), "larger than"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			get, err := operatorCertificate(tt.cert, tt.key)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("error %v, want %q", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c, err := get(nil); err != nil || c == nil {
				t.Errorf("GetCertificate = %v, %v", c, err)
			}
		})
	}
	if runtime.GOOS != "windows" {
		key := filepath.Join(one, "ca.key")
		if err := os.Chmod(key, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := operatorCertificate(filepath.Join(one, "ca-issuer.crt"), key); err == nil {
			t.Error("a key file that others can read passes")
		}
	}
}

// closer is a doer that counts the calls of CloseIdleConnections.
type closer struct {
	answer
	closed int
}

func (c *closer) CloseIdleConnections() { c.closed++ }

func TestUpstreamHealth(t *testing.T) {
	at := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	h := newUpstreamHealth(func() time.Time { return at })
	up := &closer{answer: answer{status: 200}}
	doers := h.wrap(map[string]service.Doer{"m": up})
	if again := h.wrap(map[string]service.Doer{"m": up}); again["m"] != doers["m"] {
		t.Error("a doer that a reload keeps got a new wrapper")
	}
	if _, sent := h.get("m"); sent {
		t.Fatal("a record before any fetch")
	}
	get := func() {
		req, _ := http.NewRequest(http.MethodGet, "https://up.example/", nil)
		_, _ = doers["m"].Do(req)
	}
	get()
	if f, _ := h.get("m"); !f.OK || !f.Last.Equal(at) {
		t.Fatalf("after a fetch: %+v", f)
	}
	up.status, at = 503, at.Add(time.Minute)
	get()
	up.err, up.status = errors.New("tls"), 0
	at = at.Add(time.Minute)
	get()
	if f, _ := h.get("m"); f.OK || !f.Since.Equal(at.Add(-time.Minute)) || !f.Last.Equal(at.Add(-2*time.Minute)) {
		t.Fatalf("down: %+v", f)
	}
	// A fetch that its client ended changes nothing.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://up.example/", nil)
	up.err = nil
	up.status = 200
	_, _ = doers["m"].Do(req)
	if f, _ := h.get("m"); f.OK {
		t.Errorf("a canceled fetch counted: %+v", f)
	}
	doers["m"].(interface{ CloseIdleConnections() }).CloseIdleConnections()
	(&healthDoer{d: &answer{}}).CloseIdleConnections()
	if up.closed != 1 {
		t.Errorf("closed %d", up.closed)
	}
	var none *upstreamHealth
	if got := none.wrap(map[string]service.Doer{"m": up}); got["m"] != service.Doer(up) {
		t.Error("a node without a record wraps")
	}
	if same(doerFunc(nil), doerFunc(nil)) {
		t.Error("functions compare")
	}
}

func TestTestAndRecord(t *testing.T) {
	n := &node{health: newUpstreamHealth(time.Now)}
	m := &config.Mirror{Type: "go", Upstream: "https://proxy.example/"}
	if err := n.testAndRecord(context.Background(), "g", &answer{status: 500}, m); err == nil {
		t.Fatal("a server error passed")
	}
	if _, sent := n.health.get("g"); sent {
		t.Error("a failed test request is recorded")
	}
	if err := n.testAndRecord(context.Background(), "g", &answer{status: 404, contentType: "text/plain"}, m); err != nil {
		t.Fatal(err)
	}
	if f, sent := n.health.get("g"); !sent || !f.OK {
		t.Errorf("a passed test request: %+v", f)
	}
}

// realmer is an adapter with a token server for the upstream r.example.
type realmer struct{ ecosystem.Adapter }

func (realmer) TokenRealms(host string) []string {
	if host == "r.example" {
		return []string{"auth.r.example"}
	}
	return nil
}

func TestUpstreamClientTokenRealms(t *testing.T) {
	s := config.Defaults()
	for _, mc := range []*config.Mirror{{Type: "oci", Upstream: "https://r.example/"},
		{Type: "oci", Upstream: "https://other.example/", UpstreamTokenServers: []string{"auth.r.example"}}} {
		if _, err := upstreamClient(s, mc, realmer{}); err != nil {
			t.Errorf("%s: %v", mc.Upstream, err)
		}
	}
}
