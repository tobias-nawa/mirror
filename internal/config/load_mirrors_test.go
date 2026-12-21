// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"strings"
	"testing"
)

const privateMirror = "[mirrors.p]\ntype = \"npm\"\nupstream = \"https://npm.example.com/\"\n" +
	"upstream_private_host = \"npm.example.com\"\nupstream_private_host_reason = \"our registry\"\n" +
	"upstream_private_host_owner = \"bob\"\n"

func TestLoadMirrors(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"upper case name", "[mirrors.NPM]", "m.toml:2:1: invalid mirror name. A name has 1 to 63 characters"},
		{"name starts with hyphen", "[mirrors.\"-a\"]", "invalid mirror name."},
		{"name ends with hyphen", "[mirrors.a-]", "invalid mirror name."},
		{"long name", "[mirrors." + strings.Repeat("a", 64) + "]", "invalid mirror name."},
		{"empty mirror", "[mirrors.m]", "m.toml:2:1: mirrors.m.type is required. Add the key to the table."},
		{"no upstream", "[mirrors.m]\ntype = \"npm\"", "mirrors.m.upstream is required."},
		{"empty type", "[mirrors.m]\ntype = \"\"\nupstream = \"https://a/\"", "mirrors.m.type must not be empty."},
		{"unknown type", "[mirrors.m]\ntype = \"deb\"\nupstream = \"https://a/\"", "mirrors.m.type must be a package type"},
		{"unknown key", npmMirror + "mode = \"on\"", "m.toml:5:1: unknown key."},
		{"http upstream", "[mirrors.m]\ntype = \"npm\"\nupstream = \"http://registry.npmjs.org/\"",
			"m.toml:4:12: mirrors.m.upstream is an http URL. Use https"},
		{"upstream with user", "[mirrors.m]\ntype = \"npm\"\nupstream = \"https://u@a/\"", "must not hold a user"},
		{"upstream with query", "[mirrors.m]\ntype = \"npm\"\nupstream = \"https://a/?x=1\"", "a query, or a fragment"},
		{"upstream with space", "[mirrors.m]\ntype = \"npm\"\nupstream = \"https://a/ b\"", "without spaces"},
		{"upstream port 0", "[mirrors.m]\ntype = \"npm\"\nupstream = \"https://a:0/\"", "has a port outside"},
		{"upstream bad port", "[mirrors.m]\ntype = \"npm\"\nupstream = \"https://a:99999/\"", "has a port outside"},
		{"upstream bad host", "[mirrors.m]\ntype = \"npm\"\nupstream = \"https://a_b/\"", "has a host that is"},
		{"upstream opaque", "[mirrors.m]\ntype = \"npm\"\nupstream = \"https:a\"", "must be a URL such as"},
		{"pypi upstream at the host root", "[mirrors.p]\ntype = \"pypi\"\nupstream = \"https://pypi.org/\"",
			`m.toml:4:12: mirrors.p.upstream is the root of a host. Write the simple index URL that pip takes as ` +
				`--index-url, such as "https://pypi.org/simple/".`},
		{"pypi upstream without a path", "[mirrors.p]\ntype = \"pypi\"\nupstream = \"https://pypi.example.com\"",
			"mirrors.p.upstream is the root of a host."},
		{"plain http on https", privateMirror + "upstream_plain_http = true",
			"m.toml:8:23: mirrors.p.upstream_plain_http is true and upstream is an https URL."},
		{"plain http without host", "[mirrors.m]\ntype = \"npm\"\nupstream = \"http://npm.example.com/\"\n" +
			"upstream_plain_http = true", "mirrors.m.upstream_plain_http needs upstream_private_host"},
		{"ca file without host", npmMirror + "upstream_ca_file = \"/etc/ca.pem\"",
			"mirrors.m.upstream_ca_file needs upstream_private_host"},
		{"private host with port", "[mirrors.m]\ntype = \"npm\"\nupstream = \"https://npm.example.com:8443/\"\n" +
			"upstream_private_host = \"npm.example.com:8443\"",
			"mirrors.m.upstream_private_host must be the host of upstream, written again exactly, without a port."},
		{"private host other case", "[mirrors.m]\ntype = \"npm\"\nupstream = \"https://npm.example.com/\"\n" +
			"upstream_private_host = \"NPM.example.com\"", "upstream_private_host must be the host of upstream"},
		{"auth value", npmMirror + "upstream_auth = \"token\"", `upstream_auth must be "none", "basic", or "bearer".`},
		{"basic without user", npmMirror + "upstream_auth = \"basic\"\nupstream_secret = \"env:X\"",
			`mirrors.m.upstream_auth is "basic" and upstream_user is not set.`},
		{"user without basic", npmMirror + "upstream_user = \"u\"",
			`mirrors.m.upstream_user is set only with upstream_auth = "basic".`},
		{"bearer without secret", npmMirror + "upstream_auth = \"bearer\"",
			`mirrors.m.upstream_auth is "bearer" and upstream_secret is not set.`},
		{"secret without auth", npmMirror + "upstream_secret = \"env:X\"",
			`mirrors.m.upstream_secret is not used with upstream_auth = "none".`},
		{"credentials need encryption", npmMirror + "upstream_auth = \"bearer\"\nupstream_secret = \"env:X\"",
			"mirrors.m.upstream_auth is not supported yet: files of an upstream with credentials need the encryption"},
		{"basic needs encryption", npmMirror + "upstream_auth = \"basic\"\nupstream_user = \"u\"\n" +
			"upstream_secret = " + lit("file:"+absPath()), "is not supported yet"},
		{"secret value", npmMirror + "upstream_auth = \"bearer\"\nupstream_secret = \"hunter2\"",
			"m.toml:6:19: mirrors.m.upstream_secret must be a reference (file: or env:). Move the value to a file"},
		{"relative secret file", npmMirror + "upstream_auth = \"bearer\"\nupstream_secret = \"file:secret\"",
			"upstream_secret must name an absolute path after file:."},
		{"lower case variable", npmMirror + "upstream_auth = \"bearer\"\nupstream_secret = \"env:token\"",
			"upstream_secret must name an environment variable after env: that matches [A-Z_][A-Z0-9_]*."},
		{"pull without token string", npmMirror + "pull_without_token = \"yes\"", "is a string and must be a boolean."},
	})
}

// servePair is the reason and the owner of serve_private_namespaces.
const servePair = "serve_private_namespaces_reason = \"internal\"\nserve_private_namespaces_owner = \"bob\"\n"

func TestLoadMirrorPolicies(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"namespace not declared", npmMirror + "[mirrors.m.policy]\nserve_private_namespaces = [\"@x/*\"]\n" + servePair,
			"mirrors.m.policy.serve_private_namespaces names an entry that types.npm.private_namespaces does not hold."},
		{"namespace written differently", "[types.npm]\nprivate_namespaces = [\"@x/*\"]\n" + npmMirror +
			"[mirrors.m.policy]\nserve_private_namespaces = [\"@x/a*\"]\n" + servePair, "does not hold."},
		{"namespace of another type", "[types.pypi]\nprivate_namespaces = [\"x\"]\n" + npmMirror +
			"[mirrors.m.policy]\nserve_private_namespaces = [\"x\"]\n" + servePair, "types.npm.private_namespaces"},
		{"namespace served twice", "[types.npm]\nprivate_namespaces = [\"@x/*\"]\n" + npmMirror +
			"[mirrors.m.policy]\nserve_private_namespaces = [\"@x/*\"]\n" + servePair + privateMirror +
			"[mirrors.p.policy]\nserve_private_namespaces = [\"@x/*\"]\n" + servePair,
			"mirrors.p.policy.serve_private_namespaces names an entry that the mirror m serves too."},
		{"namespace with the reason of the table only", "[types.npm]\nprivate_namespaces = [\"@x/*\"]\n" + npmMirror +
			"[mirrors.m.policy]\nserve_private_namespaces = [\"@x/*\"]\nreason = \"r\"",
			"m.toml:8:28: mirrors.m.policy.serve_private_namespaces opens a strict default without " +
				"serve_private_namespaces_reason and serve_private_namespaces_owner."},
		{"apk mirror cooldown", "[mirrors.d]\ntype = \"apk\"\nupstream = \"https://dl-cdn.alpinelinux.org/\"\n" +
			"[mirrors.d.policy]\ncooldown = \"3d\"",
			"m.toml:6:12: mirrors.d.policy.cooldown is not allowed: the package type apk has no cooldown."},
		{"pypi mirror install scripts", "[mirrors.p]\ntype = \"pypi\"\nupstream = \"https://pypi.org/simple/\"\n" +
			"[mirrors.p.policy]\ninstall_scripts = \"block\"", "only the package type npm has install scripts."},
		{"mirror shorter than type", "[types.npm.policy]\ncooldown = \"7d\"\n" + npmMirror +
			"[mirrors.m.policy]\ncooldown = \"5d\"", `mirrors.m.policy.cooldown is shorter than "7d"`},
		{"package dry run", npmMirror + "[mirrors.m.packages.a.policy]\ndry_run = true",
			"mirrors.m.packages.a.policy.dry_run is not allowed at this level."},
		{"package name with space", npmMirror + "[mirrors.m.packages.\"a b\".policy]\ncooldown = \"7d\"",
			"invalid package name in [mirrors.m.packages]."},
		{"package outside ASCII", npmMirror + "[mirrors.m.packages.\"l\u0435ft-pad\".policy]\ncooldown = \"7d\"",
			"the package name has a character outside ASCII."},
		{"package unknown key", npmMirror + "[mirrors.m.packages.a]\ncooldown = \"7d\"", "m.toml:6:1: unknown key."},
		{"package shorter than mirror", npmMirror + "[mirrors.m.policy]\ncooldown = \"7d\"\n" +
			"[mirrors.m.packages.\"left-pad\".policy]\ncooldown = \"5d\"",
			`mirrors.m.packages.left-pad.policy.cooldown is shorter than "7d"`},
		{"apk package cooldown", "[mirrors.d]\ntype = \"apk\"\nupstream = \"https://r/\"\n" +
			"[mirrors.d.packages.a.policy]\ncooldown = \"3d\"", "the package type apk has no cooldown."},
	})
}

// absPath returns an absolute path on the system that runs the test.
func absPath() string {
	return resolvedPath("secret")
}

func TestLoadMirrorValues(t *testing.T) {
	s := mustLoad(t, `
[types.npm]
private_namespaces = ["@example-corp/*"]

[mirrors.npmjs]
type = "npm"
upstream = "https://registry.npmjs.org/"
pull_without_token = true
pull_without_token_reason = "public docs build"
pull_without_token_owner = "bob"

[mirrors.npm-internal]
type = "npm"
upstream = "http://npm.example.com:8080/npm/"
upstream_private_host = "npm.example.com"
upstream_private_host_reason = "our own registry inside the network"
upstream_private_host_owner = "bob"
upstream_ca_file = "/etc/mirror/tls/internal-ca.crt"
upstream_plain_http = true
upstream_plain_http_reason = "the registry has no TLS yet"
upstream_plain_http_owner = "carol"

[mirrors.npm-internal.policy]
serve_private_namespaces = ["@example-corp/*"]
serve_private_namespaces_reason = "our own packages come from the internal registry"
serve_private_namespaces_owner = "bob"

[mirrors.npm-internal.cache]
mode = "keep"
max_size = "2TB"

[mirrors.npmjs.packages."typescript".policy]
cooldown = "1d"
reason = "pinned by a lockfile"
`)
	m := s.Mirrors["npm-internal"]
	if m.UpstreamAuth != "none" || !m.UpstreamPlainHTTP || m.Cache.Mode != "keep" || *m.Cache.MaxSize != 2000*gB ||
		m.Policy.ServePrivateNamespaces[0] != "@example-corp/*" {
		t.Errorf("npm-internal = %+v", m)
	}
	if m.UpstreamPrivateHostOwner != "bob" || m.UpstreamPlainHTTPReason != "the registry has no TLS yet" ||
		m.Policy.ServePrivateNamespacesOwner != "bob" || m.Policy.ExternalSources != "block" {
		t.Errorf("npm-internal pairs = %+v", m)
	}
	n := s.Mirrors["npmjs"]
	if !n.PullWithoutToken || n.PullWithoutTokenOwner != "bob" || *n.Packages["typescript"].Cooldown != day || n.Policy.Cooldown != nil {
		t.Errorf("npmjs = %+v", n)
	}
	if s.artifactLimit("npm", m) != 500*mB {
		t.Errorf("artifact limit = %v, want the built-in 500MB", s.artifactLimit("npm", m))
	}
}

func TestLoadNoFindingRepeatsASecret(t *testing.T) {
	const secret = "hunter2-do-not-print"
	for _, in := range []string{
		npmMirror + "upstream_auth = \"bearer\"\nupstream_secret = \"" + secret + "\"",
		"[oidc]\nissuer = \"https://login.example.com/\"\nclient_secret = \"" + secret + "\"",
		"[oidc]\nclient_secret = \"env:" + secret + "\"",
		"[policy]\ncooldown = \"" + secret + "\"",
		"[mirrors.m]\ntype = \"npm\"\nupstream = \"https://" + secret + "@a/\"",
		"[log]\n" + secret + " = 1",
		"[oidc]\nissuer = \"https://login.example.com/\"\nclient_id = \"m\"\n[oidc.role_map]\n\"" + secret + "\" = 1",
	} {
		_, err := Load("m.toml", []byte("version = 1\n"+in))
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("findings repeat the value or are missing: %v", err)
		}
	}
}

// TestLoadDocumentedPyPIUpstream loads the PyPI mirror of the config reference (docs/use/config-reference.md,
// Mirrors): it names the simple index, the URL pip takes as --index-url, and the check accepts it.
func TestLoadDocumentedPyPIUpstream(t *testing.T) {
	s := mustLoad(t, "[mirrors.pypi]\ntype = \"pypi\"\nupstream = \"https://pypi.org/simple/\"\n\n"+
		"[mirrors.pypi.policy]\ncooldown = \"7d\"\n")
	if got := s.Mirrors["pypi"].Upstream; got != "https://pypi.org/simple/" {
		t.Errorf("mirrors.pypi.upstream = %q, want the simple index of pypi.org", got)
	}
}

// TestLoadOCI: an OCI mirror has the cooldown and the dry run of decision 0081, types.oci.default_mirror names an
// OCI mirror of the file, and no mirror takes a word of the OCI routes as its name (decision 0079).
func TestLoadOCI(t *testing.T) {
	const oci = "[mirrors.hub]\ntype = \"oci\"\nupstream = \"https://registry-1.docker.io/\"\n"
	s := mustLoad(t, "[types.oci]\ndefault_mirror = \"hub\"\n[types.oci.policy]\ncooldown = \"5d\"\n"+oci+
		"[mirrors.hub.policy]\ncooldown = \"7d\"\ndry_run = true\ndry_run_until = \"2026-12-31T00:00:00Z\"\n"+
		"reason = \"trial\"\n[mirrors.hub.packages.\"library/alpine\".policy]\ncooldown = \"10d\"\n")
	if s.Types["oci"].DefaultMirror != "hub" || *s.Types["oci"].Policy.Cooldown != 5*day ||
		*s.Mirrors["hub"].Policy.Cooldown != 7*day || s.Mirrors["hub"].Policy.DryRun == nil {
		t.Errorf("oci settings %+v %+v", s.Types["oci"], s.Mirrors["hub"].Policy)
	}
	if mustLoad(t, oci).Types["oci"].DefaultMirror != "" {
		t.Error("a default mirror without the key")
	}
	runLoadCases(t, []loadCase{
		{"default mirror missing", "[types.oci]\ndefault_mirror = \"hub\"",
			`m.toml:3:18: types.oci.default_mirror names "hub", which is no OCI mirror of the config file.`},
		{"default mirror of another type", "[types.oci]\ndefault_mirror = \"m\"\n" + npmMirror,
			`types.oci.default_mirror names "m", which is no OCI mirror`},
		{"default mirror of npm", "[types.npm]\ndefault_mirror = \"m\"\n" + npmMirror, "m.toml:3:1: unknown key."},
		{"default mirror not a string", "[types.oci]\ndefault_mirror = 1", "m.toml:3:18: default_mirror is an integer"},
		{"mirror v2", "[mirrors.v2]\ntype = \"oci\"\nupstream = \"https://r/\"",
			`the mirror name "v2" is a word of the OCI routes below /v2/.`},
		{"npm mirror blobs", "[mirrors.blobs]\ntype = \"npm\"\nupstream = \"https://r/\"",
			`the mirror name "blobs" is a word of the OCI routes`},
	})
}

func TestLoadMaxListed(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"list bytes of npm", "[types.npm]\nmax_list_bytes = \"1GiB\"",
			"types.npm.max_list_bytes is a key of the package types rpm, apt, apk, pacman only."},
		{"list bytes too few", "[types.rpm]\nmax_list_bytes = \"15MiB\"",
			`types.rpm.max_list_bytes must be at least "16MiB".`},
		{"list bytes too many", "[types.rpm]\nmax_list_bytes = \"17GiB\"",
			`types.rpm.max_list_bytes must be at most "16GiB".`},
		{"list bytes as a number", "[types.rpm]\nmax_list_bytes = 20000", "must be a string"},
	})
	s := mustLoad(t, "[types.apt]\nmax_list_bytes = \"16GiB\"\n")
	if s.MaxListBytes("apt") != 16<<30 || s.MaxListBytes("rpm") != int64(DefaultMaxListBytes) {
		t.Errorf("apt = %d, rpm = %d", s.MaxListBytes("apt"), s.MaxListBytes("rpm"))
	}
}
