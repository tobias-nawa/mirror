// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import "time"

// rootKeys are the keys and tables at the top of the file, in the order of docs/use/config-reference.md.
var rootKeys = []string{
	"version", "storage", "database", "repository", "user", "admin", "tls", "log", "metrics", "host", "api",
	"policy", "types", "mirrors", "cache", "exemptions", "malware_releases", "pins", "oidc", "auth", "feed", "update",
	"alerts",
}

// Load reads a config file and returns its settings, with the built-in defaults for every key the file does not
// set. name is the file name that each finding starts with; data is the content, at most MaxFileSize bytes.
//
// Load checks every rule of docs/use/config-reference.md that the file alone decides. It reads no other file and no
// environment variable; CheckFiles does that. It only resolves the symbolic links of the configured paths, to
// compare them with the storage folder. On failure the error is an ErrorList with every finding, up to 20,
// each with line, column, and reason. No finding repeats a value from the file.
func Load(name string, data []byte) (*Settings, error) {
	doc, err := Parse(name, data)
	if err != nil {
		return nil, err
	}
	return loadDoc(name, doc)
}

// loadDoc checks a parsed file as Load does and returns its settings.
func loadDoc(name string, doc *Document) (*Settings, error) {
	l := &loader{file: name, s: Defaults(), served: map[string]string{}}
	l.s.file = name
	root := l.table(doc.Root(), "")
	root.keys(rootKeys...)
	if !l.version(root) {
		return nil, l.errs.errOrNil()
	}
	l.startSettings(root)
	l.agreedSettings(root)
	if l.stopped || len(l.errs) > 0 {
		return nil, l.errs.errOrNil()
	}
	l.rules()
	if err := l.errs.errOrNil(); err != nil {
		return nil, err
	}
	return l.s, nil
}

// version checks the version first: a file of another version can mean something else in every other key.
func (l *loader) version(root tbl) bool {
	v, ok, err := root.t.Int("version")
	switch {
	case err != nil:
		l.add(err)
	case !ok:
		l.add(root.t.Errorf("version", "version is required. Add version = 1 at the top of the file."))
	case v != 1:
		l.add(root.t.Errorf("version", "unsupported config version %d. This mirror reads version 1. Use a file "+
			"with version = 1.", v))
	default:
		root.mark("version")
		return true
	}
	return false
}

func (l *loader) startSettings(root tbl) {
	if r, ok := root.sub("storage"); ok {
		r.keys("dir")
		r.filePath("dir", &l.s.Storage.Dir)
	}
	if r, ok := root.sub("database"); ok {
		r.keys("path", "key_file", "ignore_settings", "migrate_at_start")
		r.filePath("path", &l.s.Database.Path)
		r.filePath("key_file", &l.s.Database.KeyFile)
		r.boolean("ignore_settings", &l.s.Database.IgnoreSettings)
		r.boolean("migrate_at_start", &l.s.Database.MigrateAtStart)
	}
	if r, ok := root.sub("repository"); ok {
		r.keys(append(listenerKeys, "public_url")...)
		r.listener(&l.s.Repository.Listener)
		if v, ok := r.str("public_url"); ok {
			l.s.Repository.PublicURL = v
		}
	}
	for _, p := range []struct {
		key string
		dst *WebListener
	}{{"user", &l.s.User}, {"admin", &l.s.Admin}} {
		if r, ok := root.sub(p.key); ok {
			r.keys(append(listenerKeys, "public_url", "web_ui", "api")...)
			r.listener(&p.dst.Listener)
			if v, ok := r.str("public_url"); ok {
				p.dst.PublicURL = v
			}
			r.boolean("web_ui", &p.dst.WebUI)
			r.boolean("api", &p.dst.API)
		}
	}
	if r, ok := root.sub("tls"); ok {
		r.keys("names", "ca_dir")
		r.tlsNames(&l.s.TLS.Names)
		r.filePath("ca_dir", &l.s.TLS.CADir)
	}
	if r, ok := root.sub("log"); ok {
		r.keys("level", "format")
		r.oneOf("level", &l.s.Log.Level, "debug", "info", "warn", "error")
		r.oneOf("format", &l.s.Log.Format, "text", "json")
	}
	if r, ok := root.sub("metrics"); ok {
		r.keys("enabled", "port", "addresses")
		r.boolean("enabled", &l.s.Metrics.Enabled)
		r.integer("port", 1, 65535, &l.s.Metrics.Port)
		r.addrs("addresses", &l.s.Metrics.Addresses)
	}
	if r, ok := root.sub("host"); ok {
		r.host(&l.s.Host)
	}
}

var listenerKeys = []string{"addresses", "port", "tls", "tls_cert_file", "tls_key_file", "trusted_proxies"}

func (r tbl) listener(dst *Listener) {
	r.addrs("addresses", &dst.Addresses)
	r.integer("port", 1, 65535, &dst.Port)
	var mode string
	r.oneOf("tls", &mode, string(TLSMirrorCA), string(TLSCertificate), string(TLSProxy), string(TLSOff))
	if mode != "" {
		dst.TLS = TLSMode(mode)
	}
	r.filePath("tls_cert_file", &dst.TLSCertFile)
	r.filePath("tls_key_file", &dst.TLSKeyFile)
	v, ok := r.list("trusted_proxies")
	if !ok {
		return
	}
	for _, s := range v {
		p, msg := parseProxy(s)
		if msg != "" {
			r.fail("trusted_proxies", "%s", msg)
			return
		}
		dst.TrustedProxies = append(dst.TrustedProxies, p)
	}
}

// tlsNames reads tls.names: host names and IP addresses for the server certificate, at least one, none twice.
func (r tbl) tlsNames(dst *[]string) {
	v, ok := r.list("names")
	if !ok {
		return
	}
	if len(v) == 0 {
		r.fail("names", "must name at least one host name or address for the server certificate.")
		return
	}
	for i, s := range v {
		if _, ok := parseAddr(s); !ok && !validHostName(s) {
			r.fail("names", "must hold host names and IP addresses only, such as \"mirror.example.com\".")
			return
		}
		for _, prev := range v[:i] {
			if prev == s {
				r.fail("names", "names an entry twice. Remove one.")
				return
			}
		}
	}
	*dst = v
}

func (l *loader) agreedSettings(root tbl) {
	if r, ok := root.sub("api"); ok {
		r.keys("rate_limit")
		// 1 to 1000 requests per second: docs/concepts/08-api.md, "Limits".
		r.integer("rate_limit", 1, 1000, &l.s.API.RateLimit)
	}
	l.loadPolicyTable(root, "policy", level{kind: levelGlobal, above: defaultCooldown}, &l.s.Policy)
	l.loadCacheTable(root, "cache", levelGlobal, &l.s.Cache)
	l.loadTypes(root)
	l.loadMirrors(root)
	l.loadExemptions(root, "exemptions", &l.s.Exemptions)
	l.loadExemptions(root, "malware_releases", &l.s.MalwareReleases)
	l.loadPins(root)
	l.loadOIDC(root)
	l.loadAuth(root)
	if r, ok := root.sub("feed"); ok {
		r.keys("max_age", "max_archive_size", "max_changed_records")
		// The smallest duration the file can write above "0"; at most 30 days (decision 0076).
		r.duration("max_age", span{min: time.Minute, max: 30 * day}, &l.s.Feed.MaxAge)
		// The smallest archive of a package type, NuGet, had 2.9 MB on 2026-12-19.
		var archive *Size
		if r.size("max_archive_size", 100*mB, &archive); archive != nil {
			l.s.Feed.MaxArchiveSize = *archive
		}
		r.integer("max_changed_records", 1, 1000000, &l.s.Feed.MaxChangedRecords)
	}
	if r, ok := root.sub("update"); ok {
		r.keys("check")
		r.boolean("check", &l.s.Update.Check)
	}
	if r, ok := root.sub("alerts"); ok {
		r.keys("keep_ended")
		// "30d" or longer: docs/concepts/12-alerts-and-metrics.md, "Where the state is kept".
		r.duration("keep_ended", span{min: 30 * day}, &l.s.Alerts.KeepEnded)
	}
}
