// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"

	"github.com/tobias-nawa/mirror/internal/certs"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/fileperm"
	"github.com/tobias-nawa/mirror/internal/repoapi"
	"github.com/tobias-nawa/mirror/internal/server"
	"github.com/tobias-nawa/mirror/internal/service"
)

// Size limits of the TLS files of the operator. A certificate chain in PEM has a few KiB; 1 MiB also holds a long
// chain. A private key in PEM is under 4 KiB; 64 KiB is the limit of a secret file in the config package.
const (
	maxCertFile = 1 << 20
	maxKeyFile  = 64 << 10
)

// openCA loads the CA of mirror, or creates it at the first start, and issues the server certificate for
// tls.names. The start shows the path and the fingerprint of the CA certificate, so the first connection can be
// checked (docs/concepts/07-configuration.md, "The CA of mirror").
func (n *node) openCA() error {
	ca, err := certs.LoadOrCreate(n.paths.caDir, certs.Options{})
	if err != nil {
		return err
	}
	n.ca = ca
	if ca.Created() {
		n.log.Info("created the certificate authority of this mirror", "dir", n.paths.caDir)
	}
	n.log.Info("CA certificate", "path", ca.CertPath(), "sha256_fingerprint", ca.Fingerprint())
	n.certs, err = ca.NewServer(n.settings.TLS.Names)
	return err
}

// openPorts starts the repository port, the user port, and the admin port, as far as each is turned on. A port
// that cannot be opened stops the start.
func (n *node) openPorts(anyPort bool) error {
	s := n.settings
	web := webHandler()
	for _, p := range []struct {
		name    string
		l       config.Listener
		on      bool
		health  bool
		handler http.Handler
	}{
		// The bare health routes are on the repository port and the user port; the admin port has the detailed
		// health behind a login (decision 0040, docs/concepts/06-architecture.md).
		{"repository", s.Repository.Listener, true, true, n.repository},
		{"user", s.User.Listener, s.User.Opened(), true, web},
		{"admin", s.Admin.Listener, s.Admin.Opened(), false, web},
	} {
		if !p.on {
			n.log.Info("port is off: web_ui and api are false", "port", p.name)
			continue
		}
		cfg, err := n.portConfig(p.name, p.l, p.health)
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
		n.servers = append(n.servers, &port{name: p.name, srv: srv})
		n.log.Info("port listens", "port", p.name, "addresses", fmt.Sprint(srv.Addrs()), "tls", string(cfg.TLS))
	}
	return nil
}

// portConfig maps the settings of one port to the config of its server.
func (n *node) portConfig(name string, l config.Listener, health bool) (server.Config, error) {
	if l.Port < 1 || l.Port > math.MaxUint16 {
		return server.Config{}, fmt.Errorf("%s.port %d is not a port number", name, l.Port)
	}
	c := server.Config{Name: name, Addresses: l.Addresses, Port: uint16(l.Port), Health: health}
	switch l.TLS {
	case config.TLSMirrorCA:
		c.TLS, c.GetCertificate = server.TLSMirrorCA, n.certs.GetCertificate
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
	certPEM, err := readLimited(certFile, maxCertFile, false)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readLimited(keyFile, maxKeyFile, true)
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
func readLimited(path string, limit int64, private bool) ([]byte, error) {
	name := filepath.Base(path)
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, pathless(err))
	}
	defer f.Close()
	info, err := f.Stat()
	switch {
	case err != nil:
		return nil, fmt.Errorf("read %s: %w", name, pathless(err))
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	if private {
		if err := fileperm.Check(f); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("read %s: %w", name, pathless(err))
	case int64(len(data)) > limit:
		return nil, fmt.Errorf("%s is larger than %d bytes", name, limit)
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

// webHandler is the router of the user port and the admin port. Their web UIs and APIs are not built yet, so it
// answers 404 to every path; the server answers /livez and /readyz on the user port before it. State-changing
// cross-origin requests are refused already, as on every route these ports will have
// (docs/concepts/06-architecture.md, "Three servers in one binary").
//
// TODO(#30): the routes of userapi, userweb, adminapi, and adminweb.
func webHandler() http.Handler {
	return http.NewCrossOriginProtection().Handler(http.NotFoundHandler())
}
