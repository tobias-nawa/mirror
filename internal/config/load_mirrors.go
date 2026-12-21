// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"slices"
	"strings"
	"time"
)

var cacheKeys = []string{
	"mode", "max_size", "max_unused", "min_free_disk", "max_artifact_size", "metadata_ttl", "stale_if_down",
	"scrub_interval", "scrub_rate",
}

// cacheLevels is the table of docs/use/config-reference.md, Cache: the levels where each key may stand, in the order
// global, package type, mirror.
var cacheLevels = map[string][3]bool{
	"mode":              {true, false, true},
	"max_size":          {true, false, true},
	"max_unused":        {true, false, true},
	"stale_if_down":     {true, false, true},
	"max_artifact_size": {true, true, true},
	"metadata_ttl":      {true, true, true},
	"min_free_disk":     {true, false, false},
	"scrub_interval":    {true, false, false},
	"scrub_rate":        {true, false, false},
}

func (l *loader) loadCacheTable(r tbl, key string, lv levelKind, dst *Cache) {
	c, ok := r.sub(key)
	if !ok {
		return
	}
	c.keys(cacheKeys...)
	for _, k := range c.t.Keys() {
		if levels, known := cacheLevels[k]; known && !levels[lv] {
			c.fail(k, "is not allowed at this level. The table of levels under Cache in the config reference "+
				"says where it can stand.")
		}
	}
	at := func(k string) bool { return cacheLevels[k][lv] }
	if at("mode") {
		c.oneOf("mode", &dst.Mode, "on", "off", "keep")
		c.size("max_size", mB, &dst.MaxSize)
		c.optDuration("max_unused", span{min: day}, &dst.MaxUnused)
		c.optDuration("stale_if_down", span{max: 7 * day}, &dst.StaleIfDown)
	}
	c.size("max_artifact_size", mB, &dst.MaxArtifactSize)
	c.optDuration("metadata_ttl", span{max: 24 * time.Hour}, &dst.MetadataTTL)
	if at("min_free_disk") {
		c.percent("min_free_disk", 1, 90, &dst.MinFreeDisk)
		c.optDuration("scrub_interval", span{min: day, max: 30 * day}, &dst.ScrubInterval)
		c.size("scrub_rate", mB, &dst.ScrubRate)
	}
}

// percent reads a percent from lo to hi.
func (r tbl) percent(key string, lo, hi int, dst **Percent) {
	v, ok := r.str(key)
	if !ok {
		return
	}
	p, ok := parsePercent(v)
	if !ok || p < lo || p > hi {
		r.fail(key, "must be a percent from \"%d%%\" to \"%d%%\".", lo, hi)
		return
	}
	share := Percent(p)
	*dst = &share
}

func (l *loader) loadTypes(root tbl) {
	r, ok := root.sub("types")
	if !ok {
		return
	}
	for _, name := range r.t.Keys() {
		if !slices.Contains(packageTypes, name) {
			l.add(r.t.Errorf(name, "unknown package type in [types]. Use one of %s.", strings.Join(packageTypes, ", ")))
			continue
		}
		tr, ok := r.sub(name)
		if !ok {
			continue
		}
		keys := []string{"private_namespaces", "policy", "cache", "max_list_bytes"}
		if name == "oci" {
			keys = append(keys, "default_mirror")
		}
		tr.keys(keys...)
		ts := l.s.Types[name]
		l.loadMaxListed(tr, name, ts)
		if v, ok := tr.list("private_namespaces"); ok {
			ts.PrivateNamespaces = tr.namespaces(v)
		}
		if v, ok := tr.str("default_mirror"); ok && name == "oci" {
			ts.DefaultMirror = v
		}
		l.loadPolicyTable(tr, "policy", level{kind: levelType, typ: name, above: *l.s.Policy.Cooldown}, &ts.Policy)
		l.loadCacheTable(tr, "cache", levelType, &ts.Cache)
	}
}

// loadMaxListed reads types.<type>.max_list_bytes, which only a type that keeps package lists in memory has.
func (l *loader) loadMaxListed(r tbl, typ string, ts *TypeSettings) {
	const key = "max_list_bytes"
	if !r.t.Has(key) {
		return
	}
	if !slices.Contains(listedTypes, typ) {
		r.fail(key, "is a key of the package types %s only.", strings.Join(listedTypes, ", "))
		return
	}
	var z *Size
	r.size(key, minListBytes, &z)
	if z != nil && *z > maxListBytes {
		r.fail(key, "must be at most %q.", Size(maxListBytes).String())
		return
	}
	ts.MaxListBytes = z
}

// namespaces checks types.<type>.private_namespaces: exact names or prefixes that end in "*", none twice.
func (r tbl) namespaces(v []string) []string {
	for i, ns := range v {
		if !validName(ns, true) {
			r.fail("private_namespaces", "must hold package names or prefixes that end in *, such as "+
				`"@example-corp/*", without spaces.`)
			return nil
		}
		if slices.Contains(v[:i], ns) {
			r.fail("private_namespaces", "names an entry twice. Remove one.")
			return nil
		}
		r.l.asciiName(r.t.Errorf("private_namespaces", "").Pos, ns)
	}
	return v
}

// hostList checks upstream_file_hosts and upstream_token_servers: DNS names in lower case, each once. mirror
// compares a host of the metadata or of a challenge with them byte for byte, so a scheme, a port, a path, or an
// upper-case letter would never match.
func (r tbl) hostList(key string, v []string) []string {
	for i, h := range v {
		if !validHostName(h) || strings.ToLower(h) != h {
			r.fail(key, "must hold host names in lower case, such as \"files.example.com\", "+
				"without a scheme, a port, or a path.")
			return nil
		}
		if slices.Contains(v[:i], h) {
			r.fail(key, "names a host twice. Remove one.")
			return nil
		}
	}
	return v
}

var mirrorKeys = withPairs([]string{
	"type", "upstream", "upstream_auth", "upstream_user", "upstream_secret", "upstream_private_host",
	"upstream_ca_file", "upstream_plain_http", "upstream_file_hosts", "upstream_token_servers", "pull_without_token",
	"policy", "cache", "packages",
}, mirrorOpeners)

func (l *loader) loadMirrors(root tbl) {
	r, ok := root.sub("mirrors")
	if !ok {
		return
	}
	for _, name := range r.t.Keys() {
		if !validMirrorName(name) {
			l.add(r.t.Errorf(name, "invalid mirror name. A name has 1 to 63 characters: a to z, 0 to 9, and -, "+
				"not at the start or end."))
			continue
		}
		if IsOCIPathWord(name) {
			l.add(r.t.Errorf(name, "the mirror name %q is a word of the OCI routes below /v2/. Choose another "+
				"name.", name))
			continue
		}
		if mr, ok := r.sub(name); ok {
			l.loadMirror(name, mr)
		}
	}
}

// validMirrorName reports whether s is a mirror name: it is part of the package path /<type>/<name>/.
func validMirrorName(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
	}) < 0
}

func (l *loader) loadMirror(name string, r tbl) {
	r.keys(mirrorKeys...)
	m := &Mirror{UpstreamAuth: "none", Packages: map[string]*Policy{}}
	l.s.Mirrors[name] = m
	m.Type = r.required("type")
	if m.Type != "" && !slices.Contains(packageTypes, m.Type) {
		r.fail("type", "must be a package type: %s.", strings.Join(packageTypes, ", "))
		m.Type = ""
	}
	m.Upstream = r.required("upstream")
	r.oneOf("upstream_auth", &m.UpstreamAuth, "none", "basic", "bearer")
	m.UpstreamUser, _ = r.str("upstream_user")
	if v, ok := r.str("upstream_secret"); ok {
		ref, msg := parseSecretRef(v)
		if msg != "" {
			r.fail("upstream_secret", "%s", msg)
		}
		m.UpstreamSecret = ref
	}
	m.UpstreamPrivateHost, _ = r.str("upstream_private_host")
	r.filePath("upstream_ca_file", &m.UpstreamCAFile)
	r.boolean("upstream_plain_http", &m.UpstreamPlainHTTP)
	r.boolean("pull_without_token", &m.PullWithoutToken)
	if v, ok := r.list("upstream_file_hosts"); ok {
		m.UpstreamFileHosts = r.hostList("upstream_file_hosts", v)
	}
	if v, ok := r.list("upstream_token_servers"); ok {
		m.UpstreamTokenServers = r.hostList("upstream_token_servers", v)
	}
	r.upstreamRules(m)
	for _, o := range m.openings() {
		r.opener(o)
	}
	if m.Type == "" {
		return
	}
	if m.Type == "npm" || m.Type == "cargo" {
		// The built-in value of decision 0044, so the settings carry the value in force.
		m.Policy.ExternalSources = "block"
	}
	typeLevel := l.s.Types[m.Type].Policy.Cooldown
	lv := level{kind: levelMirror, typ: m.Type, mirror: name, above: *firstSet(typeLevel, l.s.Policy.Cooldown)}
	l.loadPolicyTable(r, "policy", lv, &m.Policy)
	l.loadCacheTable(r, "cache", levelMirror, &m.Cache)
	l.loadPackages(r, m, lv)
}

func firstSet[T any](values ...*T) *T {
	for _, v := range values {
		if v != nil {
			return v
		}
	}
	return nil
}

// loadPackages reads the tables packages."<package>".policy of a mirror. They hold only cooldown and reason.
func (l *loader) loadPackages(r tbl, m *Mirror, mirrorLevel level) {
	pr, ok := r.sub("packages")
	if !ok {
		return
	}
	lv := mirrorLevel
	lv.kind = levelPackage
	lv.above = *firstSet(m.Policy.Cooldown, l.s.Types[m.Type].Policy.Cooldown, l.s.Policy.Cooldown)
	for _, name := range pr.t.Keys() {
		if !validName(name, false) {
			l.add(pr.t.Errorf(name, "invalid package name in [%s]. Write the exact name in quotes, without spaces.",
				pr.name))
			continue
		}
		p, ok := pr.sub(name)
		if !ok {
			continue
		}
		l.asciiName(p.t.Pos(), name)
		p.keys("policy")
		m.Packages[name] = &Policy{}
		l.loadPolicyTable(p, "policy", lv, m.Packages[name])
	}
}

// upstreamRules checks the keys of decision 0029 that open the address and the scheme of one upstream, and the
// credentials of an upstream.
func (r tbl) upstreamRules(m *Mirror) {
	r.upstreamURL(m)
	if m.Type != "oci" && r.t.Has("upstream_token_servers") {
		// Only a registry of the OCI distribution specification sends a client to a token server.
		r.fail("upstream_token_servers", "is used only by mirrors of the type oci. Remove the key.")
	}
	if m.UpstreamPrivateHost == "" {
		for _, k := range []string{"upstream_ca_file", "upstream_plain_http"} {
			if r.t.Has(k) && (k != "upstream_plain_http" || m.UpstreamPlainHTTP) {
				r.fail(k, "needs upstream_private_host, the exact host of upstream. Add it, or remove the key.")
			}
		}
	}
	r.authRules(m)
}

// authRules checks upstream_auth against the user and the secret it needs.
func (r tbl) authRules(m *Mirror) {
	auth := m.UpstreamAuth
	switch {
	case auth == "basic" && m.UpstreamUser == "":
		r.fail("upstream_auth", `is "basic" and upstream_user is not set. Add the user name.`)
	case auth != "basic" && r.t.Has("upstream_user"):
		r.fail("upstream_user", `is set only with upstream_auth = "basic". Remove the key.`)
	case auth != "none" && !r.t.Has("upstream_secret"):
		r.fail("upstream_auth", "is %q and upstream_secret is not set. Name the file or the variable that "+
			"holds the secret.", auth)
	case auth == "none" && r.t.Has("upstream_secret"):
		r.fail("upstream_secret", `is not used with upstream_auth = "none". Remove the key.`)
	case auth != "none":
		// Decision 0026: files of an upstream with credentials are stored encrypted, and that ships together with
		// these keys.
		r.fail("upstream_auth", "is not supported yet: files of an upstream with credentials need the encryption "+
			"of issue #120. Remove the upstream_auth keys.")
	}
}

// upstreamURL checks the address of the upstream against upstream_private_host and upstream_plain_http. The file
// check cannot know where a host name points; when it connects, the upstream client still refuses plain HTTP to a
// public address.
func (r tbl) upstreamURL(m *Mirror) {
	if m.Upstream == "" {
		return
	}
	u, msg := parseURL(m.Upstream)
	switch {
	case msg != "":
		r.fail("upstream", "%s", msg)
		return
	case u.Scheme == "http" && !m.UpstreamPlainHTTP:
		r.fail("upstream", "is an http URL. Use https, or set upstream_plain_http = true for a host named in "+
			"upstream_private_host.")
	case u.Scheme == "https" && m.UpstreamPlainHTTP:
		r.fail("upstream_plain_http", "is true and upstream is an https URL. Remove the key, or write the http URL.")
	case m.Type == "pypi" && strings.Trim(u.Path, "/") == "":
		// The adapter reads the project pages below the upstream URL, as pip does below --index-url (PEP 503). The
		// root of pypi.org is its web site, so the old form "https://pypi.org/" would fetch pages that do not exist.
		r.fail("upstream", `is the root of a host. Write the simple index URL that pip takes as --index-url, `+
			`such as "https://pypi.org/simple/".`)
	}
	if m.UpstreamPrivateHost != "" && m.UpstreamPrivateHost != u.Hostname() {
		r.fail("upstream_private_host", "must be the host of upstream, written again exactly, without a port.")
	}
}
