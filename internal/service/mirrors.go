// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/version"
)

// typeRules are the rules of a package type that no setting changes: the kind of its policy, its name rule, and
// its version rules (docs/concepts/04-policy-model.md, "Entries and exemptions").
type typeRules struct {
	kind      policy.TypeKind
	normalize policy.Normalizer
	denyKey   policy.VersionKey
	exactKey  policy.VersionKey
}

// rulesByType holds the rules of every package type that has an adapter. A mirror of another type stops the start.
// The pairs are the ones policy.VersionKey names for each type.
var rulesByType = map[string]typeRules{
	"go":    {policy.TypeWithCooldown, policy.NormalizeExact, version.GoKey, version.GoKey},
	"npm":   {policy.TypeNPM, policy.NormalizeNPM, version.SemVerKey, version.SemVerKey},
	"pypi":  {policy.TypeWithCooldown, policy.NormalizePyPI, version.PEP440Key, version.PEP440Key},
	"cargo": {policy.TypeCargo, policy.NormalizeCargo, version.SemVerKey, version.SemVerKey},
	"maven": {policy.TypeWithCooldown, policy.NormalizeMaven, version.MavenKey, version.MavenExact},
	"nuget": {policy.TypeWithCooldown, policy.NormalizeNuGet, version.NuGetKey, version.NuGetKey},
}

// mirror is one configured mirror with its merged policy.
type mirror struct {
	name, typ string
	// upstream is the upstream URL with a path that ends in "/", so a relative source resolves below it.
	upstream *url.URL
	doer     Doer
	policy   *policy.Policy
	// anonymous is mirrors.<name>.pull_without_token.
	anonymous bool
	// credentials is true for an upstream that needs credentials: decision 0042 trusts the first download of a
	// Go module from it.
	credentials bool
	// private are the private namespaces of the package type. This mirror is named for every one that a request
	// passes check 1 with.
	private []string
	// fileHosts is upstream_file_hosts.
	fileHosts   []string
	maxArtifact int64
	// base is the URL of this mirror on the repository port, which Render puts into file URLs.
	base string
}

// buildMirrors builds every mirror of s.
//
// TODO(#30): the settings and exemptions an admin saves through the admin API join the layers here.
func buildMirrors(s *config.Settings, doers map[string]Doer) (map[string]*mirror, error) {
	out := make(map[string]*mirror, len(s.Mirrors))
	repo := strings.TrimSuffix(s.RepositoryURL(), "/")
	if _, err := url.Parse(repo); err != nil || repo == "" {
		return nil, errors.New("service: the repository port has no URL: set repository.public_url or tls.names")
	}
	var errs []error
	for name, mc := range s.Mirrors {
		m, err := buildMirror(s, name, mc, doers[name])
		if err != nil {
			errs = append(errs, fmt.Errorf("service: mirror %s: %w", name, err))
			continue
		}
		m.base = repo + "/" + m.typ + "/" + name
		out[name] = m
	}
	return out, errors.Join(errs...)
}

func buildMirror(s *config.Settings, name string, mc *config.Mirror, doer Doer) (*mirror, error) {
	rules, ok := rulesByType[mc.Type]
	if !ok {
		return nil, fmt.Errorf("mirror has no adapter for package type %q", mc.Type)
	}
	if doer == nil {
		return nil, errors.New("no upstream client")
	}
	u, err := url.Parse(mc.Upstream)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return nil, errors.New("the upstream is not an http or https URL without user information")
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/"
	u.RawPath, u.RawQuery, u.Fragment = "", "", ""
	ts := s.Types[mc.Type]
	if ts == nil {
		ts = &config.TypeSettings{}
	}
	p, err := policy.Merge(layers(s, name, mc, ts, rules))
	if err != nil {
		return nil, fmt.Errorf("the policy does not merge: %w", err)
	}
	return &mirror{
		name: name, typ: mc.Type, upstream: u, doer: doer, policy: p,
		anonymous:   mc.PullWithoutToken,
		credentials: mc.UpstreamAuth != "" && mc.UpstreamAuth != "none",
		private:     normalizeNamespaces(ts.PrivateNamespaces, rules.normalize),
		fileHosts:   mc.UpstreamFileHosts,
		maxArtifact: int64(maxArtifactSize(s, mc, ts)),
	}, nil
}

// maxArtifactSize is the effective cache.max_artifact_size: the mirror, the package type, the global level, and the
// built-in value of the type, in this order (docs/concepts/09-storage-and-cache.md).
func maxArtifactSize(s *config.Settings, mc *config.Mirror, ts *config.TypeSettings) config.Size {
	for _, v := range []*config.Size{mc.Cache.MaxArtifactSize, ts.Cache.MaxArtifactSize, s.Cache.MaxArtifactSize} {
		if v != nil {
			return *v
		}
	}
	size, _, _ := config.TypeCacheDefaults(mc.Type)
	return size
}

// layers maps the config file to the levels of the policy model.
func layers(s *config.Settings, name string, mc *config.Mirror, ts *config.TypeSettings,
	rules typeRules) policy.Layers {
	g := s.Policy
	global := policy.Global{Cooldown: g.Cooldown, DryRun: dryRun(g), FeedMaxAge: s.Feed.MaxAge}
	global.AllowMalwareRelease = g.AllowMalwareRelease != nil && *g.AllowMalwareRelease
	tp := ts.Policy
	l := policy.Layers{
		Global: global,
		Type: policy.TypeLayer{
			Kind: rules.kind, Normalize: rules.normalize, DenyKey: rules.denyKey, ExactKey: rules.exactKey,
			Cooldown: tp.Cooldown, DryRun: dryRun(tp), InstallScripts: scripts(tp.InstallScripts),
			Deny: entries(tp.Deny), Allow: entries(tp.Allow), PrivateNamespaces: ts.PrivateNamespaces,
		},
		Mirror: policy.MirrorLayer{
			Cooldown: mc.Policy.Cooldown, DryRun: dryRun(mc.Policy), InstallScripts: scripts(mc.Policy.InstallScripts),
			Deny: entries(mc.Policy.Deny), Allow: entries(mc.Policy.Allow),
			Exemptions:             grants(s.Exemptions, name),
			MalwareReleases:        grants(s.MalwareReleases, name),
			ServePrivateNamespaces: mc.Policy.ServePrivateNamespaces,
		},
	}
	if mc.Policy.ExternalSources == "allow" {
		l.Mirror.AllowExternalSources = &policy.Opening{Reason: mc.Policy.ExternalSourcesReason,
			Owner: mc.Policy.ExternalSourcesOwner}
	}
	for pkg, pp := range mc.Packages {
		if pp != nil {
			l.Packages = append(l.Packages, policy.PackageLayer{Package: pkg, Cooldown: pp.Cooldown})
		}
	}
	return l
}

// dryRun maps policy.dry_run and policy.dry_run_until of one level. Nil means the level sets neither.
func dryRun(p config.Policy) *policy.DryRun {
	if p.DryRun == nil && p.DryRunUntil == nil {
		return nil
	}
	d := &policy.DryRun{On: p.DryRun != nil && *p.DryRun, Reason: p.DryRunUntilReason}
	if p.DryRunUntil != nil {
		d.Never, d.Until = p.DryRunUntil.Never, p.DryRunUntil.Time
	}
	return d
}

func scripts(v string) policy.InstallScripts {
	switch v {
	case "flag":
		return policy.ScriptsFlag
	case "block":
		return policy.ScriptsBlock
	}
	return policy.ScriptsUnset
}

func entries(rules []config.Rule) []policy.Entry {
	out := make([]policy.Entry, 0, len(rules))
	for _, r := range rules {
		out = append(out, policy.Entry{Package: r.Package, Version: r.Version, Reason: r.Reason})
	}
	return out
}

// grants returns the exemptions or releases of one mirror.
func grants(list []config.Exemption, name string) []policy.Grant {
	var out []policy.Grant
	for _, e := range list {
		if e.Mirror == name {
			out = append(out, policy.Grant{Package: e.Package, Version: e.Version, Owner: e.Owner, Reason: e.Reason,
				Expires: e.Expires})
		}
	}
	return out
}

// normalizeNamespaces writes each namespace in the form the policy compares, as policy.Merge does: a prefix such as
// "@corp/" is no valid name, so it is normalized with one letter added, which is taken off again. A namespace the
// rule refuses stays out: Merge refused the policy for it already.
func normalizeNamespaces(list []string, norm policy.Normalizer) []string {
	out := make([]string, 0, len(list))
	for _, ns := range list {
		base, star := strings.CutSuffix(ns, "*")
		if star {
			base += "a"
		}
		n, err := norm(base)
		if err != nil {
			continue
		}
		if star {
			start, ok := strings.CutSuffix(n, "a")
			if !ok {
				continue
			}
			n = start + "*"
		}
		out = append(out, n)
	}
	return out
}

// inPrivateNamespace reports whether pkg is in a private namespace of the package type. A namespace ends in "*"
// for a prefix, as in policy.Decide.
func (m *mirror) inPrivateNamespace(pkg string) bool {
	for _, ns := range m.private {
		if prefix, ok := strings.CutSuffix(ns, "*"); ok && strings.HasPrefix(pkg, prefix) || ns == pkg {
			return true
		}
	}
	return false
}

// policyOf returns the policy of m with the deny and allow entries of the database added, read for this request,
// so an entry is in force from the request after its commit, also for a version in the cache. With
// database.ignore_settings the file is the whole truth and the database is not read. An entry that does not fit the
// rules of its package type gives a nil policy, which blocks every version with policy-unavailable: a request is
// never decided on a part of the policy. An error means the entries cannot be read.
func (c *Core) policyOf(ctx context.Context, m *mirror) (*policy.Policy, error) {
	if c.fileOnly {
		return m.policy, nil
	}
	var lists [2][]policy.Entry
	for i, list := range []store.EntryList{store.DenyEntries, store.AllowEntries} {
		rows, err := c.st.PolicyEntries(ctx, list, m.typ, m.name)
		if err != nil {
			return nil, err
		}
		for _, e := range rows {
			lists[i] = append(lists[i], policy.Entry{Package: e.Package, Version: e.Version, Reason: e.Reason})
		}
	}
	if len(lists[0])+len(lists[1]) == 0 {
		return m.policy, nil
	}
	p, err := m.policy.WithEntries(lists[0], lists[1])
	if err != nil {
		c.logger.Error("an entry of the database does not fit the rules of its package type", "mirror", m.name)
		return nil, nil
	}
	return p, nil
}
