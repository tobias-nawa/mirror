// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"reflect"
	"strings"
	"testing"
)

// loadCase is a file after the line version = 1 and a finding that Load must report for it. want starts with the
// line and column where the case pins them.
type loadCase struct {
	name string
	in   string
	want string
}

func runLoadCases(t *testing.T, cases []loadCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, err := Load("m.toml", []byte("version = 1\n"+c.in))
			if err == nil {
				t.Fatalf("Load succeeded with %d mirrors, want a finding %q", len(s.Mirrors), c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("findings:\n%v\nwant one with %q", err, c.want)
			}
			if s != nil {
				t.Errorf("Load returned settings with an error")
			}
		})
	}
}

// mustLoad loads a file after the line version = 1.
func mustLoad(t *testing.T, in string) *Settings {
	t.Helper()
	s, err := Load("m.toml", []byte("version = 1\n"+in))
	if err != nil {
		t.Fatalf("Load: %v\nfile:\n%s", err, in)
	}
	return s
}

func TestLoadVersion(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"missing", "", "m.toml:1:1: version is required. Add version = 1 at the top of the file."},
		{"missing with a table", "[log]\nlevel = \"info\"", "m.toml:1:1: version is required."},
		{"version 2", "version = 2", "m.toml:1:11: unsupported config version 2. This mirror reads version 1."},
		{"string", `version = "1"`, "m.toml:1:11: version is a string and must be an integer."},
		{"syntax error", "version = 1\n[log\n", "m.toml:2:5: expected ] at the end of the header."},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load("m.toml", []byte(c.in))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Load: %v, want %q", err, c.want)
			}
		})
	}
}

func TestLoadStartSettings(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"unknown root key", "cooldwon = \"7d\"", "m.toml:2:1: unknown key. Fix the key and start again."},
		{"root key in another case", "[Policy]", "m.toml:2:1: unknown key. Keys are matched exactly. Write policy."},
		{"table as a key", "storage = 1", "m.toml:2:11: storage is an integer and must be a table."},
		{"unknown storage key", "[storage]\nfolder = \"x\"", "m.toml:3:1: unknown key."},
		{"empty path", "[storage]\ndir = \"\"", "m.toml:3:7: storage.dir must be a path"},
		{"long path", "[storage]\ndir = \"" + strings.Repeat("a", 4097) + "\"", "storage.dir must be a path"},
		{"database in storage", "[storage]\ndir = \"data\"\n[database]\npath = \"data/m.db\"",
			"m.toml:5:8: database.path is inside the storage folder of storage.dir. Move it outside."},
		{"storage is the database folder", "[storage]\ndir = \"mirror-data\"",
			"m.toml:3:7: database.path is inside the storage folder"},
		{"key file in storage", "[database]\nkey_file = \"mirror-data/storage/k\"", "database.key_file is inside"},
		{"ca in storage", "[tls]\nca_dir = \"mirror-data/storage/ca\"", "tls.ca_dir is inside the storage folder"},
		{"key file is the database", "[database]\nkey_file = \"mirror-data/mirror.db\"",
			"m.toml:3:12: database.key_file is the same file as database.path."},
		{"bool as string", "[database]\nignore_settings = \"yes\"", "ignore_settings is a string and must be a boolean."},
		{"port 0", "[repository]\nport = 0", "m.toml:3:8: repository.port must be from 1 to 65535."},
		{"port too high", "[admin]\nport = 65536", "admin.port must be from 1 to 65535."},
		{"same port", "[user]\nport = 6477", "m.toml:3:8: repository.port and user.port are both 6477. Every port"},
		{"cluster port", "[metrics]\nport = 10477", "metrics.port and the cluster port are both 10477."},
		{"metrics port off is still a port", "[admin]\nport = 20477", "admin.port and metrics.port are both 20477."},
		{"no address", "[repository]\naddresses = []", "repository.addresses must name at least one address."},
		{"host name", "[user]\naddresses = [\"localhost\"]", "user.addresses must hold IP addresses"},
		{"address with port", "[user]\naddresses = [\"127.0.0.1:80\"]", "user.addresses must hold IP addresses"},
		{"address with zone", "[admin]\naddresses = [\"fe80::1%eth0\"]", "admin.addresses must hold IP addresses"},
		{"mapped address", "[repository]\naddresses = [\"127.0.0.1\", \"::ffff:127.0.0.1\"]",
			"repository.addresses must hold IP addresses"},
		{"mapped unspecified", "[admin]\naddresses = [\"::ffff:0.0.0.0\"]", "admin.addresses must hold IP addresses"},
		{"mapped tls name", "[tls]\nnames = [\"::ffff:127.0.0.1\"]", "tls.names must hold host names"},
		{"proxy for everyone", "[user]\ntls = \"proxy\"\ntrusted_proxies = [\"0.0.0.0/0\"]",
			"user.trusted_proxies must not hold a prefix wider than /8 for IPv4 or /32 for IPv6: a client inside"},
		{"proxy v6 for everyone", "[user]\ntls = \"proxy\"\ntrusted_proxies = [\"::/0\"]", "wider than /8"},
		{"proxy mapped prefix", "[user]\ntls = \"proxy\"\ntrusted_proxies = [\"::ffff:192.0.2.0/120\"]",
			"user.trusted_proxies must hold IP addresses or prefixes"},
		{"public url with zone", "[user]\npublic_url = \"https://[fe80::1%25eth0]/\"",
			"user.public_url has an IP address with a zone, or an IPv4 address written as IPv6."},
		{"public url mapped", "[user]\npublic_url = \"https://[::ffff:192.0.2.1]/\"", "written as IPv6"},
		{"address twice", "[admin]\naddresses = [\"::1\", \"::1\"]", "admin.addresses names an address twice."},
		{"unspecified and another", "[repository]\naddresses = [\"0.0.0.0\", \"192.0.2.1\"]",
			`names "0.0.0.0" or "::" next to another address of the same family.`},
		{"unspecified v6 and another", "[repository]\naddresses = [\"::1\", \"::\"]", `names "0.0.0.0" or "::"`},
	})
}

func TestLoadListenerSettings(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"tls mode", "[user]\ntls = \"on\"", `user.tls must be "mirror-ca", "certificate", "proxy", or "off".`},
		{"certificate without files", "[user]\ntls = \"certificate\"",
			`m.toml:3:7: user.tls is "certificate" and tls_cert_file is not set. Set both files, or remove the tls line.`},
		{"certificate without key", "[user]\ntls = \"certificate\"\ntls_cert_file = \"c.pem\"",
			`user.tls is "certificate" and tls_key_file is not set.`},
		{"cert file without mode", "[admin]\ntls_cert_file = \"c.pem\"",
			`m.toml:3:17: admin.tls_cert_file is set only with tls = "certificate".`},
		{"key file without mode", "[repository]\ntls = \"off\"\ntls_key_file = \"k.pem\"",
			`repository.tls_key_file is set only with tls = "certificate".`},
		{"proxy without proxies", "[repository]\ntls = \"proxy\"",
			`repository.tls is "proxy" and trusted_proxies is empty.`},
		{"proxy with empty proxies", "[repository]\ntls = \"proxy\"\ntrusted_proxies = []",
			`repository.tls is "proxy" and trusted_proxies is empty.`},
		{"proxies without proxy", "[user]\ntrusted_proxies = [\"192.0.2.5\"]",
			`user.trusted_proxies is set only with tls = "proxy".`},
		{"proxy prefix with host bits", "[user]\ntls = \"proxy\"\ntrusted_proxies = [\"192.0.2.5/28\"]",
			"user.trusted_proxies must hold IP addresses or prefixes"},
		{"proxy host name", "[user]\ntls = \"proxy\"\ntrusted_proxies = [\"proxy.example.com\"]",
			"user.trusted_proxies must hold IP addresses or prefixes"},
		{"http public url", "[user]\npublic_url = \"http://mirror.example.com\"",
			`m.toml:3:14: user.public_url is an http URL and user.tls is "mirror-ca". Write https`},
		{"https public url without tls", "[admin]\ntls = \"off\"\npublic_url = \"https://mirror.example.com\"",
			`admin.public_url is an https URL and admin.tls is "off".`},
		{"public url with user", "[user]\npublic_url = \"https://a:b" + "@" + "mirror.example.com\"",
			"user.public_url must not hold a user or a password."},
		{"public url with query", "[user]\npublic_url = \"https://mirror.example.com/?a\"", "without spaces, a query"},
		{"public url with fragment", "[user]\npublic_url = \"https://mirror.example.com/#a\"", "or a fragment."},
		{"public url ftp", "[user]\npublic_url = \"ftp://mirror.example.com\"", "user.public_url must be a URL such"},
		{"public url empty", "[user]\npublic_url = \"\"", "user.public_url must be a URL such"},
		{"public url bad host", "[user]\npublic_url = \"https://a_b/\"", "has a host that is neither a host name"},
		{"public url bad port", "[user]\npublic_url = \"https://a:0/\"", "has a port outside 1 to 65535."},
		{"web_ui as integer", "[admin]\nweb_ui = 1", "web_ui is an integer and must be a boolean."},
		{"repository has no web ui", "[repository]\nweb_ui = false", "m.toml:3:1: unknown key."},
		{"no names", "[tls]\nnames = []", "tls.names must name at least one host name or address"},
		{"name with space", "[tls]\nnames = [\"a b\"]", "tls.names must hold host names and IP addresses only"},
		{"wildcard name", "[tls]\nnames = [\"*.example.com\"]", "tls.names must hold host names"},
		{"long label", "[tls]\nnames = [\"" + strings.Repeat("a", 64) + ".com\"]", "tls.names must hold host names"},
		{"name twice", "[tls]\nnames = [\"a\", \"a\"]", "tls.names names an entry twice."},
		{"log level", "[log]\nlevel = \"verbose\"", `log.level must be "debug", "info", "warn", or "error".`},
		{"log format", "[log]\nformat = \"xml\"", `log.format must be "text" or "json".`},
		{"metrics enabled string", "[metrics]\nenabled = \"true\"", "enabled is a string and must be a boolean."},
		{"metrics no address", "[metrics]\naddresses = []", "metrics.addresses must name at least one address."},
	})
}

func TestLoadStopsAfterTwentyErrors(t *testing.T) {
	var b strings.Builder
	b.WriteString("[log]\n")
	for i := range 30 {
		b.WriteString("k" + strings.Repeat("x", i) + " = 1\n")
	}
	_, err := Load("m.toml", []byte("version = 1\n"+b.String()))
	list, ok := err.(ErrorList)
	if !ok || len(list) != maxErrors+1 {
		t.Fatalf("got %d findings (%v), want %d", len(list), err, maxErrors+1)
	}
	if !strings.Contains(list[maxErrors].Msg, "stopped after 20 errors") {
		t.Errorf("last finding = %q", list[maxErrors].Msg)
	}
}

func TestLoadStartSettingsValues(t *testing.T) {
	s := mustLoad(t, `
[storage]
dir = "/var/lib/mirror/storage"
[database]
path = "/var/lib/mirror/mirror.db"
ignore_settings = true
migrate_at_start = false
[repository]
addresses = ["0.0.0.0", "::"]
port = 443
tls = "proxy"
trusted_proxies = ["192.0.2.5", "198.51.100.0/24"]
[user]
tls = "certificate"
tls_cert_file = "/etc/mirror/tls/user.crt"
tls_key_file = "/etc/mirror/tls/user.key"
public_url = "https://mirror.example.com"
[admin]
tls = "off"
public_url = "http://127.0.0.1:4477/"
web_ui = false
api = false
[tls]
names = ["mirror.example.com", "192.0.2.10"]
[log]
level = "warn"
format = "json"
[metrics]
enabled = true
port = 9477
`)
	r := s.Repository
	expect(t,
		check{"repository.port", r.Port, 443},
		check{"repository.tls", r.TLS, TLSProxy},
		check{"repository.addresses", len(r.Addresses), 2},
		check{"proxy address", r.TrustedProxies[0].Bits(), 32},
		check{"proxy prefix", r.TrustedProxies[1].String(), "198.51.100.0/24"},
		check{"ignore_settings", s.Database.IgnoreSettings, true},
		check{"migrate_at_start", s.Database.MigrateAtStart, false},
		check{"user.tls_key_file", s.User.TLSKeyFile, "/etc/mirror/tls/user.key"},
		check{"admin opened", s.Admin.Opened(), false},
		check{"FromFile admin.web_ui", s.FromFile("admin.web_ui"), true},
		check{"FromFile admin.port", s.FromFile("admin.port"), false},
		check{"log.level", s.Log.Level, "warn"},
		check{"metrics.enabled", s.Metrics.Enabled, true},
		check{"metrics.port", s.Metrics.Port, 9477},
		check{"tls.names", s.TLS.Names, []string{"mirror.example.com", "192.0.2.10"}},
	)
}

// check is one value that a test expects.
type check struct {
	name      string
	got, want any
}

func expect(t *testing.T, checks ...check) {
	t.Helper()
	for _, c := range checks {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}
