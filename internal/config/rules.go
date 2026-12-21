// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
)

// clusterPort is the port between the nodes (decision 0038). It has no key, and no other port may take it.
const clusterPort = 10477

// rules checks the keys of different tables that must fit together. It runs after every table was read without a
// finding, so each value has its type and its range.
func (l *loader) rules() {
	l.portRules()
	l.listenerRules("repository", &l.s.Repository.Listener)
	l.publicURLRule("repository", l.s.Repository.TLS, l.s.Repository.PublicURL, "a package client")
	for _, p := range []struct {
		name string
		w    *WebListener
	}{{"user", &l.s.User}, {"admin", &l.s.Admin}} {
		l.listenerRules(p.name, &p.w.Listener)
		l.publicURLRule(p.name, p.w.TLS, p.w.PublicURL, "a browser")
	}
	l.pathRules()
	l.cacheRules()
	l.defaultMirrorRule()
	l.startWarnings()
}

// portRules checks that every port of the node differs, the metrics port and the cluster port included.
func (l *loader) portRules() {
	ports := []struct {
		key  string
		port int
	}{
		{"repository.port", l.s.Repository.Port}, {"user.port", l.s.User.Port}, {"admin.port", l.s.Admin.Port},
		{"metrics.port", l.s.Metrics.Port}, {"the cluster port", clusterPort},
	}
	for i, a := range ports {
		for _, b := range ports[:i] {
			if a.port == b.port {
				l.at(fmt.Sprintf("%s and %s are both %d. Every port of the node differs.", b.key, a.key, a.port),
					a.key, b.key)
			}
		}
	}
}

// listenerRules checks the TLS mode of a port against the keys it needs (decision 0019).
func (l *loader) listenerRules(name string, ln *Listener) {
	key := func(k string) string { return name + "." + k }
	switch ln.TLS {
	case TLSCertificate:
		for _, k := range []string{"tls_cert_file", "tls_key_file"} {
			if !l.s.FromFile(key(k)) {
				l.at(fmt.Sprintf(`%s is "certificate" and %s is not set. Set both files, or remove the tls line.`,
					key("tls"), k), key("tls"))
			}
		}
	case TLSProxy:
		if len(ln.TrustedProxies) == 0 {
			l.at(fmt.Sprintf(`%s is "proxy" and trusted_proxies is empty. List the addresses of the proxy.`,
				key("tls")), key("tls"))
		}
	}
	for _, k := range []string{"tls_cert_file", "tls_key_file"} {
		if ln.TLS != TLSCertificate && l.s.FromFile(key(k)) {
			l.at(fmt.Sprintf(`%s is set only with tls = "certificate". Remove the key, or set the mode.`, key(k)), key(k))
		}
	}
	if ln.TLS != TLSProxy && l.s.FromFile(key("trusted_proxies")) {
		l.at(fmt.Sprintf(`%s is set only with tls = "proxy". Remove the key, or set the mode.`,
			key("trusted_proxies")), key("trusted_proxies"))
	}
}

// publicURLRule checks public_url: a URL without a query or a fragment whose scheme matches the TLS mode of the
// port, http only with tls = "off". client names who uses the address.
func (l *loader) publicURLRule(name string, tls TLSMode, publicURL, client string) {
	key := name + ".public_url"
	if publicURL == "" && !l.s.FromFile(key) {
		return
	}
	u, msg := parseURL(publicURL)
	if msg == "" {
		msg = serverAddress(u)
	}
	switch {
	case msg != "":
		l.at(key+" "+msg, key)
	case u.Scheme == "http" && tls != TLSOff:
		l.at(fmt.Sprintf(`%s is an http URL and %s.tls is %q. Write https, the scheme %s uses for the port.`,
			key, name, tls, client), key)
	case u.Scheme == "https" && tls == TLSOff:
		l.at(fmt.Sprintf(`%s is an https URL and %s.tls is "off". Write http, or turn TLS on.`, key, name), key)
	}
}

// serverAddress returns the message for a public address that no client can reach a server at: an unspecified,
// broadcast, or multicast IP address, or a path with a "." or ".." segment, which a client resolves away
// (RFC 3986, section 5.2.4), so the links built from it would point elsewhere.
func serverAddress(u *url.URL) string {
	if a, err := netip.ParseAddr(u.Hostname()); err == nil &&
		(a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
		return "has an IP address that is no server: unspecified, broadcast, or multicast. Write the address " +
			"or the name clients connect to."
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return `has a "." or ".." segment in its path. Write the path without them.`
		}
	}
	return ""
}

// pathRules checks that the database, its key, and the CA are outside the storage folder: the storage folder holds
// only blobs/, tmp/, and quarantine/ (docs/concepts/09-storage-and-cache.md).
func (l *loader) pathRules() {
	storage := resolvedPath(l.s.Storage.Dir)
	for _, p := range []struct{ key, path string }{
		{"database.path", l.s.Database.Path}, {"database.key_file", l.s.Database.KeyFile}, {"tls.ca_dir", l.s.TLS.CADir},
	} {
		if inside(storage, resolvedPath(p.path)) {
			l.at(p.key+" is inside the storage folder of storage.dir. Move it outside.", p.key, "storage.dir")
		}
	}
	if resolvedPath(l.s.Database.Path) == resolvedPath(l.s.Database.KeyFile) {
		l.at("database.key_file is the same file as database.path. Name another file.", "database.key_file",
			"database.path")
	}
}

// resolvedPath returns the absolute form of a path with the symbolic links of its existing part resolved, the file
// the start would open: a link must not put the database into the storage folder unnoticed. The part that does not
// exist yet is kept as written. Windows and macOS compare paths without case by default, so the form is lower case
// there.
func resolvedPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	dir, rest := filepath.Clean(p), ""
	for {
		if target, err := filepath.EvalSymlinks(dir); err == nil {
			p = filepath.Join(target, rest)
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		rest = filepath.Join(filepath.Base(dir), rest)
		dir = parent
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		p = strings.ToLower(p)
	}
	return p
}

// inside reports whether p is dir or a path below it.
func inside(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// artifactLimit returns the cache.max_artifact_size in force for a package type, or for one mirror of it: the most
// specific level that sets it, else the built-in value of the type.
func (s *Settings) artifactLimit(typ string, m *Mirror) Size {
	var mirrorLevel *Size
	if m != nil {
		mirrorLevel = m.Cache.MaxArtifactSize
	}
	if v := firstSet(mirrorLevel, s.Types[typ].Cache.MaxArtifactSize, s.Cache.MaxArtifactSize); v != nil {
		return *v
	}
	return typeCache[typ].maxArtifact
}

// defaultMirrorRule checks types.oci.default_mirror: empty, or the name of an OCI mirror of the file. Any other
// name would send the pulls of a Docker daemon to a mirror that is not there, or to one of another type.
func (l *loader) defaultMirrorRule() {
	name := l.s.Types["oci"].DefaultMirror
	if name == "" {
		return
	}
	if m := l.s.Mirrors[name]; m == nil || m.Type != "oci" {
		l.at(fmt.Sprintf("types.oci.default_mirror names %q, which is no OCI mirror of the config file. Name a "+
			"mirror of the type oci, or remove the key.", name), "types.oci.default_mirror")
	}
}

// cacheRules checks that each cache.max_size is at least the largest cache.max_artifact_size in force under it: a
// file larger than the cache could never be stored.
func (l *loader) cacheRules() {
	global := *l.s.Cache.MaxSize
	for _, t := range packageTypes {
		if limit := l.s.artifactLimit(t, nil); limit > global {
			l.at(fmt.Sprintf("cache.max_size, %q, is smaller than the cache.max_artifact_size of the package type "+
				"%s, %q. Raise max_size, or lower max_artifact_size.", global, t, limit),
				"cache.max_size", "types."+t+".cache.max_artifact_size", "cache.max_artifact_size")
			return
		}
	}
	for _, name := range sortedKeys(l.s.Mirrors) {
		m := l.s.Mirrors[name]
		size := *firstSet(m.Cache.MaxSize, l.s.Cache.MaxSize)
		if limit := l.s.artifactLimit(m.Type, m); limit > size {
			p := "mirrors." + name + ".cache."
			l.at(fmt.Sprintf("the cache.max_size of the mirror %s, %q, is smaller than its cache.max_artifact_size, "+
				"%q. Raise max_size, or lower max_artifact_size.", name, size, limit),
				p+"max_size", p+"max_artifact_size", "types."+m.Type+".cache.max_artifact_size",
				"cache.max_artifact_size", "cache.max_size")
		}
	}
}
