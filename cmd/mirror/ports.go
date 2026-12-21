// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"path/filepath"
	"time"

	"github.com/tobias-nawa/mirror/internal/certs"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/repoapi"
	"github.com/tobias-nawa/mirror/internal/server"
	"github.com/tobias-nawa/mirror/internal/service"
)

// openCA loads the CA of mirror, or creates it at the first start, and issues the server certificate for
// tls.names. The start shows the path and the fingerprint of the CA certificate, so the first connection can be
// checked (docs/concepts/07-configuration.md, "The CA of mirror").
func (n *node) openCA() error {
	// The node holds the CA folder until it stops, so mirror certs new-ca cannot replace the CA it signs with.
	ca, err := certs.Open(n.paths.caDir, n.settings().TLS.Names, certs.Options{})
	if err != nil {
		return err
	}
	n.ca = ca
	if ca.Created() {
		n.log.Info("created the certificate authority of this mirror", "dir", n.paths.caDir)
	}
	n.log.Info("CA certificate", "path", ca.CertPath(), "sha256_fingerprint", ca.Fingerprint())
	n.certs, err = ca.NewServer(n.settings().TLS.Names)
	return err
}

// portSpec is one of the three ports as the settings describe it.
type portSpec struct {
	name    string
	l       config.Listener
	on      bool
	health  bool
	handler http.Handler
}

// portSpecs returns the repository port, the user port, the admin port, and the metrics port of s. The bare health
// routes are on the repository port and the user port; the admin port has the detailed health behind a login
// (decision 0040, docs/concepts/06-architecture.md).
func (n *node) portSpecs(s *config.Settings) []portSpec {
	return []portSpec{
		{"repository", s.Repository.Listener, true, true, n.repository},
		{"user", s.User.Listener, s.User.Opened(), true, n.user},
		{"admin", s.Admin.Listener, s.Admin.Opened(), false, n.admin},
		{"metrics", metricsListener(s.Metrics), s.Metrics.Enabled, false, n.metrics},
	}
}

// offReason is the reason of the log line of a port that is off.
func offReason(name string) string {
	if name == "metrics" {
		return "metrics.enabled is false"
	}
	return "web_ui and api are false"
}

// openPorts starts the repository port, the user port, the admin port, and the metrics port, as far as each is
// turned on. A port that cannot be opened stops the start.
func (n *node) openPorts(anyPort bool) error {
	sources := certSources{}
	defer func() { n.tlsPorts.Store(&sources) }()
	for _, p := range n.portSpecs(n.settings()) {
		if !p.on {
			n.log.Info("port is off: "+offReason(p.name), "port", p.name)
			continue
		}
		cfg, err := portConfig(p.name, p.l, p.health, n.certs)
		if err != nil {
			return err
		}
		if anyPort {
			cfg.Port = 0
		}
		srv, err := server.New(cfg, p.handler, n.core.Ready, n.log)
		if err != nil {
			return err
		}
		if err := srv.Start(); err != nil {
			return err
		}
		sources.add(p.name, cfg, n.certs)
		n.servers = append(n.servers, &port{name: p.name, srv: srv})
		n.log.Info("port listens", "port", p.name, "addresses", fmt.Sprint(srv.Addrs()), "tls", string(cfg.TLS))
	}
	return nil
}

// certSources give the end of validity of the server certificate of each port in force that serves TLS, by port,
// for the metrics.
type certSources map[string]func() time.Time

// add records the source of a port that serves TLS: the server certificate of the CA, read without renewing it, so
// a scrape never issues one, or the fixed certificate of the operator.
func (c certSources) add(name string, cfg server.Config, issuer *certs.Server) {
	switch {
	case cfg.TLS == server.TLSMirrorCA && issuer != nil:
		c[name] = issuer.NotAfter
	case cfg.TLS == server.TLSCertificate && cfg.GetCertificate != nil:
		// The certificate of the operator does not depend on the client hello and never changes until a reload.
		if cert, err := cfg.GetCertificate(&tls.ClientHelloInfo{}); err == nil && cert != nil {
			end := leafEnd(cert)
			c[name] = func() time.Time { return end }
		}
	}
}

// portConfig maps the settings of one port to the config of its server. A port in the mode mirror-ca gets its
// certificate from issuer; a port in the mode certificate reads the files of the operator now.
func portConfig(name string, l config.Listener, health bool, issuer *certs.Server) (server.Config, error) {
	if l.Port < 1 || l.Port > math.MaxUint16 {
		return server.Config{}, fmt.Errorf("%s.port %d is not a port number", name, l.Port)
	}
	c := server.Config{Name: name, Addresses: l.Addresses, Port: uint16(l.Port), Health: health}
	switch l.TLS {
	case config.TLSMirrorCA:
		c.TLS, c.GetCertificate = server.TLSMirrorCA, issuer.GetCertificate
	case config.TLSCertificate:
		get, err := operatorCertificate(l.TLSCertFile, l.TLSKeyFile)
		if err != nil {
			return server.Config{}, fmt.Errorf("%s.tls_cert_file and %s.tls_key_file: %w", name, name, err)
		}
		c.TLS, c.GetCertificate = server.TLSCertificate, get
	case config.TLSProxy:
		c.TLS, c.ClientAddress, c.TrustedProxies = server.TLSProxy, server.FromForwardedFor, l.TrustedProxies
	case config.TLSOff:
		c.TLS = server.TLSOff
	default:
		return server.Config{}, fmt.Errorf("%s.tls %q is not a TLS mode", name, l.TLS)
	}
	return c, nil
}

// operatorCertificate loads the certificate chain and the private key of the operator. The key file must be
// readable by the user mirror runs as only, checked on the open file.
func operatorCertificate(certFile, keyFile string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	certPEM, err := readLimited(certFile, config.MaxCertFile, false)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readLimited(keyFile, config.MaxKeyFile, true)
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// The error of X509KeyPair names no key material.
		return nil, err
	}
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil }, nil
}

// readLimited reads a regular file of at most limit bytes. With private, only the user mirror runs as may read it.
// The open does not wait for a writer, so a FIFO in place of the file cannot stop a start or a reload.
func readLimited(path string, limit int64, private bool) ([]byte, error) {
	data, err := config.ReadFile(path, private, limit)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return data, nil
}

// repositoryHandler is the router of the repository port: the routes of repoapi for every package type.
func repositoryHandler(core *service.Core, ads []ecosystem.Adapter, log *slog.Logger) http.Handler {
	return withClientAddress(repoapi.New(core, repoapi.Options{Adapters: ads, Logger: log}))
}

// withClientAddress hands the client address that server took from the connection or from a trusted proxy to the
// core. repoapi imports only ecosystem (docs/concepts/06-architecture.md), so cmd/mirror, which imports both, joins
// them. Without the address the core refuses a pull without a token, and the audit log could not name the client.
func withClientAddress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if addr, ok := server.ClientAddr(r.Context()); ok {
			r = r.WithContext(service.WithClientAddress(r.Context(), addr))
		}
		next.ServeHTTP(w, r)
	})
}
