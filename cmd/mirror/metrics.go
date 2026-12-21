// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"regexp"
	"runtime"
	runtimemetrics "runtime/metrics"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/metrics"
	"github.com/tobias-nawa/mirror/internal/server"
	"github.com/tobias-nawa/mirror/internal/service"
)

// The metrics port (docs/concepts/12-alerts-and-metrics.md, "The metrics port"): the metrics package serves the one
// route and writes the document; cmd/mirror passes it the check of the token, through the API, and the families,
// which it reads from the parts of the node. A scrape reads state that mirror keeps anyway and starts no work.
//
// The families of concept 12 whose source does not exist yet:
//   - TODO(#296): mirror_http_requests, mirror_http_request_duration_seconds, mirror_http_sent_bytes,
//     mirror_http_refused, mirror_package_requests, mirror_decisions, mirror_cache_lookups,
//     mirror_upstream_requests, mirror_upstream_request_duration_seconds, mirror_upstream_received_bytes,
//     mirror_database_commit_duration_seconds, mirror_audit_entries, mirror_audit_failures, mirror_cpu_seconds,
//     mirror_logins, mirror_feed_updates, and mirror_alerts_raised.
//   - TODO(#297): mirror_cluster_confirmation_age_seconds, mirror_cluster_round_trip_max_seconds, and
//     mirror_cluster_leader_changes.
//   - TODO(#248): mirror_cache_evicted_bytes.
//   - TODO(#270): mirror_scrub_read_bytes, mirror_scrub_findings, and mirror_scrub_pass_duration_seconds.
//   - TODO(#237): mirror_quarantine_size_bytes, mirror_volume_free_bytes, and mirror_volume_size_bytes.

// metricsListener is the listener of the metrics port: always TLS with a certificate of the CA of mirror, which no
// setting turns off.
func metricsListener(m config.Metrics) config.Listener {
	return config.Listener{Addresses: m.Addresses, Port: m.Port, TLS: config.TLSMirrorCA}
}

// metricsHandler is the handler of the metrics port.
func (n *node) metricsHandler() http.Handler {
	return metrics.Handler(metrics.Options{Check: n.checkScrape, Collect: n.collectMetrics, Logger: n.log})
}

// checkScrape has the API check the credential of a scrape, with the client address that the server took from
// the connection.
func (n *node) checkScrape(r *http.Request) (func(), *metrics.Refusal) {
	ctx := r.Context()
	if addr, ok := server.ClientAddr(ctx); ok {
		ctx = service.WithClientAddress(ctx, addr)
	}
	release, err := n.api.CheckMetrics(ctx, service.Credentials{Authorization: r.Header.Values("Authorization"),
		Cookie: r.Header.Values("Cookie")})
	if err != nil {
		return nil, refusalOf(err)
	}
	return release, nil
}

// refusalOf is the answer to a scrape that the API refused. An error that is no problem answers with a fixed text,
// since its text can name a value of the database.
func refusalOf(err error) *metrics.Refusal {
	var p *service.Problem
	if !errors.As(err, &p) {
		p = service.NewProblem(service.ProblemInternal, "mirror cannot check the token now")
	}
	return &metrics.Refusal{Status: p.Status(), RetryAfter: p.RetryAfter, Message: p.Detail}
}

// Timing of the numbers that come from the database (docs/concepts/12-alerts-and-metrics.md, "The metrics port":
// a scrape starts no work of its own). A sweep reads them every gaugeInterval, the use of the cache, which reads
// every blob, every cacheInterval; a scrape takes the last read. Numbers older than gaugeStale are not served: a
// scrape then answers 503, so a broken sweep shows as a failed scrape and not as numbers that stopped changing.
const (
	gaugeInterval = 15 * time.Second
	cacheInterval = 5 * time.Minute
	gaugeStale    = 4 * gaugeInterval
)

// errStale refuses a scrape without current numbers from the database.
var errStale = errors.New("the numbers from the database are older than a minute")

// gauges are the numbers of one read of the database for the metrics.
type gauges struct {
	at       time.Time
	alerts   alerts.Counts
	expiring int
	// cacheAt is the time of the read of the use of the cache, which the reads in between keep.
	// TODO(#30): count the blobs where the package request stores them and the eviction drops them.
	cacheAt            time.Time
	cacheBlobs, cached int64
	// database is the size of the database file, or -1 when it cannot be read.
	database int64
}

// refreshGauges reads the numbers of the metrics from the database at now. One read at a time: the last read to
// start is the last one stored.
func (n *node) refreshGauges(ctx context.Context, now time.Time) error {
	n.gaugeMu.Lock()
	defer n.gaugeMu.Unlock()
	prev := n.gauges.Load()
	g := &gauges{at: now, database: -1}
	var err error
	if g.alerts, err = n.alerts.Counts(ctx); err != nil {
		return err
	}
	if g.expiring, err = n.st.CountExpiring(ctx, now, now.Add(expiringWithin)); err != nil {
		return err
	}
	if prev != nil && now.Sub(prev.cacheAt) < cacheInterval {
		g.cacheAt, g.cacheBlobs, g.cached = prev.cacheAt, prev.cacheBlobs, prev.cached
	} else {
		if g.cacheBlobs, g.cached, err = n.st.CacheTotal(ctx); err != nil {
			return err
		}
		g.cacheAt = now
	}
	if fi, err := os.Stat(n.paths.database); err == nil {
		g.database = fi.Size()
	}
	n.gauges.Store(g)
	return nil
}

// sweepGauges is one turn of the sweep of the metrics: it writes the refusals of locked clients that no audit entry
// carries, and reads the numbers while the metrics port is on.
func (n *node) sweepGauges(ctx context.Context) {
	if n.api != nil {
		n.api.SweepRefused(ctx)
	}
	if !n.settings().Metrics.Enabled || n.alerts == nil {
		n.gauges.Store(nil)
		return
	}
	if err := n.refreshGauges(ctx, time.Now()); err != nil {
		// The error comes from the database, never from a request.
		n.log.Error("the numbers of the metrics were not read", "error", err)
	}
}

// runGauges runs sweepGauges at once, every gaugeInterval, and when a reload turns the metrics port on, until ctx
// ends.
func (n *node) runGauges(ctx context.Context) {
	t := time.NewTicker(gaugeInterval)
	defer t.Stop()
	for {
		n.sweepGauges(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-n.gaugeKick:
		}
	}
}

// kickGauges has the sweep read the numbers now, without waiting.
func (n *node) kickGauges() {
	select {
	case n.gaugeKick <- struct{}{}:
	default:
	}
}

// collectMetrics returns the families of one scrape from the values that the node holds.
func (n *node) collectMetrics(context.Context) ([]metrics.Family, error) {
	g := n.gauges.Load()
	if g == nil || time.Since(g.at) > gaugeStale {
		return nil, errStale
	}
	s := n.settings()
	out := append(n.storageFamilies(g, s), n.alertFamilies(g)...)
	out = append(out, gauge("mirror_tokens_expiring", "", float64(g.expiring)))
	out = append(out, n.processFamilies()...)
	out = append(out, n.certificateFamilies()...)
	out = append(out, n.feedFamilies(s)...)
	return append(out, clusterFamilies()...), nil
}

// labelValue is the form of a label value from outside the code, such as the version of the build.
var labelValue = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

// fixedOr returns v when it has the form of a label value, else "unknown".
func fixedOr(v string) string {
	if labelValue.MatchString(v) {
		return v
	}
	return "unknown"
}

func gauge(name, unit string, v float64, labels ...metrics.Label) metrics.Family {
	return metrics.Family{Name: name, Type: metrics.Gauge, Unit: unit,
		Samples: []metrics.Sample{{Labels: labels, Value: v}}}
}

func seconds(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// processFamilies are the build, the start, the memory, and the readiness of this node.
func (n *node) processFamilies() []metrics.Family {
	mem := []runtimemetrics.Sample{{Name: "/memory/classes/total:bytes"}}
	runtimemetrics.Read(mem)
	var held float64
	if mem[0].Value.Kind() == runtimemetrics.KindUint64 {
		held = float64(mem[0].Value.Uint64())
	}
	return []metrics.Family{
		{Name: "mirror_build", Type: metrics.Info, Samples: []metrics.Sample{{Labels: []metrics.Label{
			{Name: "version", Value: fixedOr(version)}, {Name: "go_version", Value: fixedOr(runtime.Version())}},
			Value: 1}}},
		gauge("mirror_start_timestamp_seconds", "seconds", seconds(n.started)),
		gauge("mirror_runtime_memory_bytes", "bytes", held),
		// A node without a core, which only a test builds, is not ready.
		gauge("mirror_ready", "", boolValue(n.core != nil && n.core.Ready())),
	}
}

// storageFamilies are the use of the cache and the size of the database file.
func (n *node) storageFamilies(g *gauges, s *config.Settings) []metrics.Family {
	out := []metrics.Family{gauge("mirror_cache_size_bytes", "bytes", float64(g.cached)),
		gauge("mirror_cache_blobs", "", float64(g.cacheBlobs))}
	if limit := sizeOf(s.Cache.MaxSize); limit > 0 {
		out = append(out, gauge("mirror_cache_limit_bytes", "bytes", float64(limit)))
	}
	if g.database >= 0 {
		out = append(out, gauge("mirror_database_size_bytes", "bytes", float64(g.database)))
	}
	return out
}

// feedFamilies are feed.max_age and the time of the last complete update of each package type.
func (n *node) feedFamilies(s *config.Settings) []metrics.Family {
	out := []metrics.Family{gauge("mirror_feed_max_age_seconds", "seconds", s.Feed.MaxAge.Seconds())}
	if n.feed == nil {
		return out
	}
	return append(out, readFamilies(n.feed.ReadTimes())...)
}

// readFamilies are the times of the last complete update of each package type that has one, of the fixed set of
// package types only.
func readFamilies(read map[string]time.Time) []metrics.Family {
	var out []metrics.Family
	f := metrics.Family{Name: "mirror_feed_read_timestamp_seconds", Type: metrics.Gauge, Unit: "seconds"}
	for _, typ := range config.PackageTypes() {
		if t, ok := read[typ]; ok {
			f.Samples = append(f.Samples, metrics.Sample{Labels: []metrics.Label{{Name: "type", Value: typ}},
				Value: seconds(t)})
		}
	}
	if len(f.Samples) > 0 {
		out = append(out, f)
	}
	return out
}

// certificateFamilies are the ends of validity of the CA and of the certificate of each port in force that serves
// TLS.
func (n *node) certificateFamilies() []metrics.Family {
	f := metrics.Family{Name: "mirror_certificate_expiry_timestamp_seconds", Type: metrics.Gauge, Unit: "seconds"}
	add := func(name string, end time.Time) {
		if !end.IsZero() {
			f.Samples = append(f.Samples, metrics.Sample{Labels: []metrics.Label{{Name: "certificate", Value: name}},
				Value: seconds(end)})
		}
	}
	if n.ca != nil {
		add("ca", n.ca.NotAfter())
	}
	if sources := n.tlsPorts.Load(); sources != nil {
		for _, name := range []string{"repository", "user", "admin", "metrics"} {
			if end, ok := (*sources)[name]; ok {
				add(name, end())
			}
		}
	}
	if len(f.Samples) == 0 {
		return nil
	}
	return []metrics.Family{f}
}

func leafEnd(c *tls.Certificate) time.Time {
	if c.Leaf != nil {
		return c.Leaf.NotAfter
	}
	if len(c.Certificate) == 0 {
		return time.Time{}
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return time.Time{}
	}
	return leaf.NotAfter
}

// expiringWithin is the time before its end from which a machine token counts as expiring (token-expiring).
const expiringWithin = 14 * 24 * time.Hour

// alertFamilies are the active alerts of each kind, always one series per kind, and the state of each check of the
// status endpoint as a stateset.
func (n *node) alertFamilies(g *gauges) []metrics.Family {
	active := metrics.Family{Name: "mirror_alerts", Type: metrics.Gauge}
	for _, c := range g.alerts.Kinds {
		active.Samples = append(active.Samples, metrics.Sample{Labels: []metrics.Label{{Name: "kind", Value: c.Kind},
			{Name: "severity", Value: string(c.Severity)}, {Name: "scope", Value: string(c.Scope)}},
			Value: float64(c.Count)})
	}
	check := metrics.Family{Name: "mirror_check", Type: metrics.StateSet}
	for _, name := range alerts.Checks {
		state := "off"
		if sev, ok := g.alerts.Checks[name]; ok {
			state = string(sev)
		}
		for _, v := range checkValues {
			check.Samples = append(check.Samples, metrics.Sample{Labels: []metrics.Label{{Name: "check", Value: name},
				{Name: "mirror_check", Value: v}}, Value: boolValue(v == state)})
		}
	}
	return []metrics.Family{active, check}
}

// checkValues are the states of a check. A check without an active alert reports off, as the status endpoint does:
// this version does not run every check yet, and silence must not read as health.
var checkValues = []string{"ok", "info", "warning", "critical", "off"}

// clusterFamilies are the cluster families of a single node: one reachable voting node, which is the leader and
// can lose no node (docs/concepts/12-alerts-and-metrics.md, "Metric families").
func clusterFamilies() []metrics.Family {
	nodes := metrics.Family{Name: "mirror_cluster_nodes", Type: metrics.Gauge}
	for _, kind := range []string{"voting", "standby", "serve-only"} {
		for _, state := range []string{"reachable", "unreachable", "behind"} {
			nodes.Samples = append(nodes.Samples, metrics.Sample{Labels: []metrics.Label{{Name: "kind", Value: kind},
				{Name: "state", Value: state}}, Value: boolValue(kind == "voting" && state == "reachable")})
		}
	}
	return []metrics.Family{nodes, gauge("mirror_cluster_can_lose_nodes", "", 0), gauge("mirror_cluster_leader", "", 1)}
}
