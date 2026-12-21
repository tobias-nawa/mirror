// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/cargo"
	"github.com/tobias-nawa/mirror/internal/ecosystem/gomod"
	"github.com/tobias-nawa/mirror/internal/ecosystem/maven"
	"github.com/tobias-nawa/mirror/internal/ecosystem/npm"
	"github.com/tobias-nawa/mirror/internal/ecosystem/nuget"
	"github.com/tobias-nawa/mirror/internal/ecosystem/pypi"
	"github.com/tobias-nawa/mirror/internal/gosumdb"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/upstream"
	versions "github.com/tobias-nawa/mirror/internal/version"
)

// Time limits of every upstream client. The core bounds the metadata of a request and the download of a file with
// its own deadlines (service.DefaultMetadataTimeout, service.DefaultFileTimeout); these limits cut off a connection
// that hangs before them.
const (
	// upstreamDialTimeout covers the DNS lookup and the TCP connect: 30 seconds is the dial timeout of
	// http.DefaultTransport.
	upstreamDialTimeout = 30 * time.Second
	// upstreamTLSTimeout is the TLS handshake timeout of http.DefaultTransport.
	upstreamTLSTimeout = 10 * time.Second
	// upstreamHeaderTimeout bounds the wait for the answer to start. A registry builds a large package document
	// first, which takes seconds, not a minute.
	upstreamHeaderTimeout = time.Minute
	// upstreamMaxRedirects is the limit net/http follows by default (https://pkg.go.dev/net/http#Client).
	upstreamMaxRedirects = 10
)

// newAdapters returns one adapter of every package type that the core has rules for, each with the name and version
// rules of the policy, so a policy entry and a request meet one rule. sums is the reader of the Go checksum database;
// without it no Go module file has a hash, and the core blocks it with hash-missing.
func newAdapters(sums gomod.Sums) ([]ecosystem.Adapter, error) {
	// Each New fails only for a missing rule, so one check covers all four.
	py, errPy := pypi.New(pypi.Options{Normalize: policy.NormalizePyPI, VersionKey: versions.PEP440Key,
		VersionNormal: versions.PEP440Normal})
	cg, errCargo := cargo.New(cargo.Options{Normalize: policy.NormalizeCargo, VersionKey: versions.SemVerKey})
	mv, errMaven := maven.New(maven.Options{Normalize: policy.NormalizeMaven, VersionKey: versions.MavenKey,
		Compare: versions.MavenCompare})
	ng, errNuGet := nuget.New(nuget.Options{Normalize: policy.NormalizeNuGet, VersionKey: versions.NuGetKey})
	if err := errors.Join(errPy, errCargo, errMaven, errNuGet); err != nil {
		return nil, err
	}
	gm := gomod.New(gomod.Options{Sums: sums})
	return []ecosystem.Adapter{gm, npm.New(), py, cg, mv, ng}, nil
}

// newSums returns the reader of the Go checksum database on the database of the node (decision 0042); alert raises
// and clears its alerts.
func newSums(st gosumdb.State, logger *slog.Logger, alert func(kind string, raised bool)) (*gosumdb.DB, error) {
	c, err := gosumdb.NewClient()
	if err != nil {
		return nil, err
	}
	return gosumdb.New(gosumdb.Options{State: st, Client: c, Logger: logger, Alert: alert})
}

// upstreamClients builds the SSRF-safe client of every mirror. Its targets are the origin of the upstream, the file
// hosts the adapter declares for that upstream, and upstream_file_hosts (decision 0045): no other host is reached.
func upstreamClients(s *config.Settings, ads []ecosystem.Adapter) (map[string]service.Doer, error) {
	byType := make(map[string]ecosystem.Adapter, len(ads))
	for _, a := range ads {
		byType[a.Type()] = a
	}
	out := make(map[string]service.Doer, len(s.Mirrors))
	var errs []error
	for _, name := range sortedNames(s.Mirrors) {
		c, err := upstreamClient(s, s.Mirrors[name], byType[s.Mirrors[name].Type])
		if err != nil {
			errs = append(errs, fmt.Errorf("mirrors.%s: %w", name, err))
			continue
		}
		out[name] = c
	}
	return out, errors.Join(errs...)
}

func sortedNames(m map[string]*config.Mirror) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// upstreamClient builds the client of one mirror. a is nil for a package type without an adapter; the core then
// refuses the mirror.
func upstreamClient(s *config.Settings, mc *config.Mirror, a ecosystem.Adapter) (*upstream.Client, error) {
	main, err := mainTarget(mc)
	if err != nil {
		return nil, err
	}
	targets := []upstream.Target{main}
	hosts := append([]string(nil), mc.UpstreamFileHosts...)
	if fh, ok := a.(ecosystem.FileHoster); ok {
		hosts = append(hosts, fh.FileHosts(main.Host)...)
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		h = strings.ToLower(h)
		// A file host is reached over https on port 443, as the core checks it (decision 0045).
		if seen[h] || main.Scheme == "https" && main.Host == h && (main.Port == 0 || main.Port == 443) {
			continue
		}
		seen[h] = true
		targets = append(targets, upstream.Target{Scheme: "https", Host: h})
	}
	return upstream.New(upstream.Options{
		Targets:               targets,
		MaxBytes:              maxArtifactSize(s, mc),
		DialTimeout:           upstreamDialTimeout,
		TLSHandshakeTimeout:   upstreamTLSTimeout,
		ResponseHeaderTimeout: upstreamHeaderTimeout,
		RequestTimeout:        service.DefaultFileTimeout,
		MaxRedirects:          upstreamMaxRedirects,
	})
}

// mainTarget is the origin of the upstream with the permissions of decision 0029 that the mirror sets.
func mainTarget(mc *config.Mirror) (upstream.Target, error) {
	u, err := url.Parse(mc.Upstream)
	if err != nil || u.Hostname() == "" {
		return upstream.Target{}, errors.New("upstream is not a URL with a host")
	}
	t := upstream.Target{Scheme: u.Scheme, Host: strings.ToLower(u.Hostname()), PlainHTTP: mc.UpstreamPlainHTTP,
		PrivateHost: mc.UpstreamPrivateHost != ""}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 || n > math.MaxUint16 {
			return upstream.Target{}, fmt.Errorf("upstream port %q is not a port number", p)
		}
		t.Port = uint16(n)
	}
	if mc.UpstreamCAFile != "" {
		pem, err := readLimited(mc.UpstreamCAFile, config.MaxCertFile, false)
		if err != nil {
			return upstream.Target{}, fmt.Errorf("upstream_ca_file: %w", err)
		}
		t.RootCAs = x509.NewCertPool()
		if !t.RootCAs.AppendCertsFromPEM(pem) {
			return upstream.Target{}, errors.New("upstream_ca_file holds no certificate in PEM")
		}
	}
	if t.Credential, err = credential(mc); err != nil {
		return upstream.Target{}, err
	}
	return t, nil
}

// credential builds the Authorization header of upstream_auth from the secret it names. The client sends it only to
// the origin of the upstream, and the core stores the files of this mirror encrypted (decision 0026). No error holds
// the secret.
func credential(mc *config.Mirror) (upstream.Credential, error) {
	if mc.UpstreamAuth == "" || mc.UpstreamAuth == "none" {
		return upstream.Credential{}, nil
	}
	secret, err := config.ReadSecret(mc.UpstreamSecret)
	if err != nil {
		return upstream.Credential{}, fmt.Errorf("upstream_secret: %w", err)
	}
	defer clear(secret)
	var c upstream.Credential
	if mc.UpstreamAuth == "basic" {
		c, err = upstream.BasicCredential(mc.UpstreamUser, string(secret))
	} else {
		c, err = upstream.BearerCredential(string(secret))
	}
	if err != nil {
		return upstream.Credential{}, fmt.Errorf("upstream_auth: %w", err)
	}
	return c, nil
}

// maxArtifactSize is the effective cache.max_artifact_size of the mirror: the mirror, the package type, the global
// level, and the built-in value of the type, in this order (docs/concepts/09-storage-and-cache.md). The core checks
// it for every file; the client applies it to every answer, metadata included, so no answer can be larger.
func maxArtifactSize(s *config.Settings, mc *config.Mirror) int64 {
	levels := []*config.Size{mc.Cache.MaxArtifactSize}
	if ts := s.Types[mc.Type]; ts != nil {
		levels = append(levels, ts.Cache.MaxArtifactSize)
	}
	for _, v := range append(levels, s.Cache.MaxArtifactSize) {
		if v != nil {
			return int64(*v)
		}
	}
	size, _, _ := config.TypeCacheDefaults(mc.Type)
	return int64(size)
}
