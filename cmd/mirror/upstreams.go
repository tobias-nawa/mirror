// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/cargo"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro/apt"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro/rpm"
	"github.com/tobias-nawa/mirror/internal/ecosystem/gomod"
	"github.com/tobias-nawa/mirror/internal/ecosystem/maven"
	"github.com/tobias-nawa/mirror/internal/ecosystem/npm"
	"github.com/tobias-nawa/mirror/internal/ecosystem/nuget"
	"github.com/tobias-nawa/mirror/internal/ecosystem/pypi"
	"github.com/tobias-nawa/mirror/internal/gosumdb"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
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
// without it no Go module file has a hash, and the core blocks it with hash-missing. aptIndexes keeps the indexes
// that clients of an APT mirror fetched across restarts; nil keeps them in memory only.
func newAdapters(sums gomod.Sums, aptIndexes apt.IndexLog) ([]ecosystem.Adapter, error) {
	// Each New fails only for a missing rule, so one check covers all of them.
	py, errPy := pypi.New(pypi.Options{Normalize: policy.NormalizePyPI, VersionKey: versions.PEP440Key,
		VersionNormal: versions.PEP440Normal})
	cg, errCargo := cargo.New(cargo.Options{Normalize: policy.NormalizeCargo, VersionKey: versions.SemVerKey})
	mv, errMaven := maven.New(maven.Options{Normalize: policy.NormalizeMaven, VersionKey: versions.MavenKey,
		Compare: versions.MavenCompare})
	ng, errNuGet := nuget.New(nuget.Options{Normalize: policy.NormalizeNuGet, VersionKey: versions.NuGetKey})
	rp, errRPM := rpm.New(rpm.Options{Normalize: policy.NormalizeRPM, VersionKey: versions.RPMKey})
	ap, errAPT := apt.New(apt.Options{Normalize: policy.NormalizeAPT, VersionKey: versions.DebKey,
		Indexes: aptIndexes})
	if err := errors.Join(errPy, errCargo, errMaven, errNuGet, errRPM, errAPT); err != nil {
		return nil, err
	}
	gm := gomod.New(gomod.Options{Sums: sums})
	return []ecosystem.Adapter{gm, npm.New(), py, cg, mv, ng, rp, ap}, nil
}

// aptIndexLog keeps the index paths of the APT adapter in the database of the node (decision 0084).
type aptIndexLog struct {
	st  *store.Store
	log *slog.Logger
}

// Record stores the path. A failure costs only the restore after a restart, so it is logged and the request goes
// on; the error names no path.
func (l aptIndexLog) Record(ctx context.Context, mirror, upstreamURL string, p apt.IndexPath, max int) {
	err := l.st.RecordIndexPath(ctx, store.IndexScope{Type: apt.Type, Mirror: mirror, Upstream: upstreamURL},
		store.IndexPath{Dir: p.Dir, Path: p.Path, Used: p.Used}, max)
	if err != nil {
		l.log.Error("an index path of an APT mirror was not stored", "error", err)
	}
}

func (l aptIndexLog) Paths(ctx context.Context, mirror, upstreamURL string, max int) ([]apt.IndexPath, error) {
	paths, err := l.st.IndexPaths(ctx, store.IndexScope{Type: apt.Type, Mirror: mirror, Upstream: upstreamURL}, max)
	out := make([]apt.IndexPath, 0, len(paths))
	for _, p := range paths {
		out = append(out, apt.IndexPath{Dir: p.Dir, Path: p.Path, Used: p.Used})
	}
	return out, err
}

// indexPathLimiter is the APT adapter, which keeps types.apt.max_index_paths index folders per mirror.
type indexPathLimiter interface {
	SetMaxIndexPaths(n int)
}

// limitLists puts types.<type>.max_listed_packages and types.apt.max_index_paths of s in force on every adapter
// that keeps package lists in memory.
func limitLists(ads []ecosystem.Adapter, s *config.Settings) {
	for _, a := range ads {
		if l, ok := a.(distro.ListLimiter); ok {
			l.SetMaxListed(s.MaxListedPackages(a.Type()))
		}
		if l, ok := a.(indexPathLimiter); ok {
			l.SetMaxIndexPaths(s.MaxIndexPaths(a.Type()))
		}
	}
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
	// A mirror of the database holds its CA as content, which the admin API checked; it never names a file.
	if mc.UpstreamCAPEM != "" {
		t.RootCAs = x509.NewCertPool()
		if !t.RootCAs.AppendCertsFromPEM([]byte(mc.UpstreamCAPEM)) {
			return upstream.Target{}, errors.New("upstream_ca_pem holds no certificate in PEM")
		}
	}
	return t, nil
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

// upstreamHealth records the fetches of this node from the upstream of each mirror, for the upstream state of
// listMirrors and getMirror (UpstreamState of api/openapi.yaml). It is node state: a restart starts without a
// record. It is safe for concurrent use.
type upstreamHealth struct {
	now     func() time.Time
	mu      sync.Mutex
	fetches map[string]service.UpstreamFetch
	// wrapped is the doer of each mirror with its record, so that a reload that keeps a doer keeps its wrapper too.
	wrapped map[string]*healthDoer
}

func newUpstreamHealth(now func() time.Time) *upstreamHealth {
	return &upstreamHealth{now: now, fetches: map[string]service.UpstreamFetch{}, wrapped: map[string]*healthDoer{}}
}

// record records a fetch from the upstream of name: served is false for a fetch that did not reach the upstream or
// got a server error.
func (h *upstreamHealth) record(name string, served bool) {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	f, sent := h.fetches[name]
	switch {
	case served:
		f = service.UpstreamFetch{OK: true, Last: now}
	case !sent || f.OK:
		f.OK, f.Since = false, now
	}
	h.fetches[name] = f
}

// get is the service.UpstreamHealth of the node.
func (h *upstreamHealth) get(name string) (service.UpstreamFetch, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f, sent := h.fetches[name]
	return f, sent
}

// wrap returns the doers with each fetch recorded under the name of its mirror. Without a record, as in a test of
// one part of the node, it returns doers.
func (h *upstreamHealth) wrap(doers map[string]service.Doer) map[string]service.Doer {
	if h == nil {
		return doers
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[string]service.Doer, len(doers))
	wrapped := make(map[string]*healthDoer, len(doers))
	for name, d := range doers {
		w := h.wrapped[name]
		if w == nil || !same(w.d, d) {
			w = &healthDoer{name: name, d: d, h: h}
		}
		out[name], wrapped[name] = w, w
	}
	h.wrapped = wrapped
	return out
}

// healthDoer is the doer of one mirror that records each fetch.
type healthDoer struct {
	name string
	d    service.Doer
	h    *upstreamHealth
}

func (w *healthDoer) Do(req *http.Request) (*http.Response, error) {
	resp, err := w.d.Do(req)
	// A request that its client ended says nothing about the upstream.
	if req.Context().Err() == nil {
		w.h.record(w.name, err == nil && resp.StatusCode < http.StatusInternalServerError)
	}
	return resp, err
}

// CloseIdleConnections closes the idle connections of the doer it wraps, when it keeps any.
func (w *healthDoer) CloseIdleConnections() {
	if c, ok := w.d.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// same reports whether a and b are one doer. A doer of a type that cannot be compared, such as a function of a
// test, is never the same.
func same(a, b service.Doer) bool {
	t := reflect.TypeOf(a)
	return t == reflect.TypeOf(b) && t.Comparable() && a == b
}
