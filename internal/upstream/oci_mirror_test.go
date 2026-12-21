// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream_test

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/oci"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/repoapi"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

// ociNow is the clock of the core; later moves it forward.
var ociNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// ociMirror is a mirror of type oci named main, with the repository port on TLS and the real upstream client in
// front of a registry.
type ociMirror struct {
	port  *httptest.Server
	token string
	later atomic.Int64
	// addr is the host and port of the repository port, the registry a client names.
	addr string
}

// ociFeed lists no version, read an hour before the clock of the core.
type ociFeed struct{ now func() time.Time }

func (f ociFeed) Lookup(context.Context, string, string, string) (policy.Feed, error) {
	return policy.Feed{Status: policy.FeedNotListed, ReadAt: f.now().Add(-time.Hour)}, nil
}

// newOCIMirror starts a mirror of reg. The upstream client resolves both names of reg to 127.0.0.1, trusts the
// certificate of reg, and may ask the token server; everything else is the configuration a host would have.
func newOCIMirror(t *testing.T, reg *registry) *ociMirror {
	t.Helper()
	m := &ociMirror{port: httptest.NewUnstartedServer(nil)}
	m.addr = m.port.Listener.Addr().String()
	t.Cleanup(m.port.Close)
	s := config.Defaults()
	s.Repository.PublicURL = "https://" + m.addr
	s.Mirrors["main"] = &config.Mirror{Type: oci.Type, Upstream: fmt.Sprintf("https://%s:%d/", regHost, reg.port()),
		UpstreamAuth: "none"}
	pool := x509.NewCertPool()
	pool.AddCert(reg.srv.Certificate())
	target := func(host string) upstream.Target {
		return upstream.Target{Scheme: "https", Host: host, Port: reg.port(), PrivateHost: true, RootCAs: pool}
	}
	client, err := upstream.NewLoopbackClient(upstream.Options{Targets: []upstream.Target{target(regHost),
		target(authHost)}, TokenServers: []string{authHost}, MaxBytes: 1 << 20, DialTimeout: 5 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		RequestTimeout: 30 * time.Second, MaxRedirects: 3}, regHost, authHost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	now := func() time.Time { return ociNow.Add(time.Duration(m.later.Load())) }
	opts := service.Options{Settings: s, Feed: ociFeed{now}, Now: now, Logger: slog.New(slog.DiscardHandler),
		Upstreams: map[string]service.Doer{"main": client}}
	m.token = ociParts(t, &opts)
	core, err := service.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	m.port.Config.Handler = repoapi.New(core, repoapi.Options{Adapters: []ecosystem.Adapter{oci.New()}})
	m.port.StartTLS()
	return m
}

// ociParts opens the database, the blob store, the audit log, and the accounts of opts in a private folder, and
// returns a machine pull token for the mirror main.
func ociParts(t *testing.T, opts *service.Options) string {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(root, "db", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	bs, err := blob.Open(filepath.Join(root, "storage"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bs.Close() })
	log, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := auth.NewManager(st, auth.DefaultSettings(), service.AuthAudit(log))
	if err != nil {
		t.Fatal(err)
	}
	operator := auth.LocalActor("root").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
	tk, err := accounts.CreateToken(context.Background(), operator, auth.TokenRequest{
		Kind: auth.PullToken, Name: "ci", Machine: true, Mirrors: []string{"main"}})
	if err != nil {
		t.Fatal(err)
	}
	opts.Store, opts.Blobs, opts.Audit, opts.Auth = st, bs, log, service.NewTokens(accounts)
	return tk.Secret.Reveal()
}
