// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service/entries"
	"github.com/tobias-nawa/mirror/internal/store"
)

// mirror is one configured mirror with its merged policy.
type mirror struct {
	name, typ string
	// upstream is the upstream URL with a path that ends in "/", so a relative source resolves below it.
	upstream *url.URL
	doer     Doer
	policy   *policy.Policy
	// entries adds the deny and allow entries of the database to policy, unless fileOnly
	// (database.ignore_settings) makes the config file the whole truth.
	entries  *entries.Mirror
	fileOnly bool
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

// recordScope is the Mirror of the hash keys of m: its name when its upstream needs credentials, whose records and
// blobs are private to it, and "" for the type-wide records of public mirrors.
func (m *mirror) recordScope() string {
	if m.credentials {
		return m.name
	}
	return ""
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

// CheckPolicies merges the policy of every mirror of s as the start does, without upstream clients, so `mirror
// config check` finds what would stop the start: a package type without an adapter, and an entry, a namespace, or
// a name that the rules of the package type refuse. It reads no database.
func CheckPolicies(s *config.Settings) error {
	names := make([]string, 0, len(s.Mirrors))
	for name := range s.Mirrors {
		names = append(names, name)
	}
	slices.Sort(names)
	var errs []error
	for _, name := range names {
		if _, _, _, err := mirrorPolicy(s, name, s.Mirrors[name]); err != nil {
			errs = append(errs, fmt.Errorf("mirror %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// mirrorPolicy merges the policy of the mirror name from the layers of s.
func mirrorPolicy(s *config.Settings, name string, mc *config.Mirror) (*policy.Policy, entries.Rules,
	*config.TypeSettings, error) {
	rules, ok := entries.RulesOf(mc.Type)
	if !ok {
		return nil, rules, nil, fmt.Errorf("mirror has no adapter for package type %q", mc.Type)
	}
	ts := s.Types[mc.Type]
	if ts == nil {
		ts = &config.TypeSettings{}
	}
	p, err := policy.Merge(layers(s, name, mc, ts, rules))
	if err != nil {
		return nil, rules, nil, fmt.Errorf("the policy does not merge: %w", err)
	}
	return p, rules, ts, nil
}

func buildMirror(s *config.Settings, name string, mc *config.Mirror, doer Doer) (*mirror, error) {
	p, rules, ts, err := mirrorPolicy(s, name, mc)
	if err != nil {
		return nil, err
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
	return &mirror{
		name: name, typ: mc.Type, upstream: u, doer: doer, policy: p, entries: entries.NewMirror(name, mc.Type, p),
		fileOnly:    s.Database.IgnoreSettings,
		anonymous:   mc.PullWithoutToken,
		credentials: mc.UpstreamAuth != "" && mc.UpstreamAuth != "none",
		private:     normalizeNamespaces(ts.PrivateNamespaces, rules.Normalize),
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
	rules entries.Rules) policy.Layers {
	g := s.Policy
	global := policy.Global{Cooldown: g.Cooldown, DryRun: dryRun(g), FeedMaxAge: s.Feed.MaxAge}
	global.AllowMalwareRelease = g.AllowMalwareRelease != nil && *g.AllowMalwareRelease
	tp := ts.Policy
	l := policy.Layers{
		Global: global,
		Type: policy.TypeLayer{
			Kind: rules.Kind, Normalize: rules.Normalize, DenyKey: rules.DenyKey, ExactKey: rules.ExactKey,
			Cooldown: tp.Cooldown, DryRun: dryRun(tp), InstallScripts: scripts(tp.InstallScripts),
			Deny: fileRules(tp.Deny), Allow: fileRules(tp.Allow), PrivateNamespaces: ts.PrivateNamespaces,
		},
		Mirror: policy.MirrorLayer{
			Cooldown: mc.Policy.Cooldown, DryRun: dryRun(mc.Policy), InstallScripts: scripts(mc.Policy.InstallScripts),
			Deny: fileRules(mc.Policy.Deny), Allow: fileRules(mc.Policy.Allow),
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

func fileRules(rules []config.Rule) []policy.Entry {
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

// policyOf returns the policy of m with the deny and allow entries of the database added. It reads the entries
// only after a change (see entries.Mirror.Policy), so an entry is in force from the request after its commit, also
// for a version in the cache. With database.ignore_settings the file is the whole truth and the database is not
// read. An entry that the policy cannot take gives a nil policy, which blocks every version with
// policy-unavailable: a request is never decided on a part of the policy. An error means the entries cannot be read.
func (c *Core) policyOf(ctx context.Context, m *mirror) (*policy.Policy, error) {
	if m.fileOnly {
		return m.policy, nil
	}
	p, _, err := m.entries.Policy(ctx, c.st, c.now(), func(bad *entries.BadEntry) {
		c.logger.Error("an entry of the database blocks every version of the mirror until it is removed",
			"mirror", m.name, "entry", bad.Error())
	})
	return p, err
}

// CheckEntryTypes refuses settings in which a mirror has another package type than the entries of the database
// that were added on it (see entries.CheckTypes). New runs it at the start; a reload runs it before it builds the
// new mirrors.
func CheckEntryTypes(ctx context.Context, st *store.Store, s *config.Settings) error {
	if s.Database.IgnoreSettings {
		return nil
	}
	mirrors := make(map[string]string, len(s.Mirrors))
	for name, mc := range s.Mirrors {
		if mc != nil {
			mirrors[name] = mc.Type
		}
	}
	if err := entries.CheckTypes(ctx, st, mirrors); err != nil {
		return fmt.Errorf("service: %w", err)
	}
	return nil
}

// CheckNewMirrorType refuses a new mirror name of package type typ when deny or allow entries of the database on
// that name, left from an earlier mirror of the name, have another type: they would block the mirror from its start,
// so they go first. The answer is wrong-state and names the entries.
func (a *API) CheckNewMirrorType(ctx context.Context, name, typ string) error {
	err := entries.CheckTypes(ctx, a.st, map[string]string{name: typ})
	var te *entries.TypeError
	switch {
	case errors.As(err, &te):
		return NewProblem(ProblemWrongState, te.Error())
	case err != nil:
		return a.readFailed("the entries of the mirror", err)
	}
	return nil
}
