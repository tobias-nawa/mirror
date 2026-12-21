// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"testing"
	"time"
)

// exemption is a complete [[exemptions]] entry for the mirror m of npmMirror, with one key replaced or left out.
func exemption(table string, replace map[string]string) string {
	out := "[[" + table + "]]\n"
	for _, k := range []string{"mirror", "package", "version", "owner", "reason", "expires"} {
		v, ok := replace[k]
		if !ok {
			v = map[string]string{"mirror": `"m"`, "package": `"undici"`, "version": `"8.14.1"`, "owner": `"alice"`,
				"reason": `"a fix"`, "expires": `"2026-12-07T00:00:00Z"`}[k]
		}
		if v != "" {
			out += k + " = " + v + "\n"
		}
	}
	return out
}

const releasesOn = "[policy]\nallow_malware_release = true\nallow_malware_release_reason = \"false reports\"\n" +
	"allow_malware_release_owner = \"alice\"\n"

func TestLoadLists(t *testing.T) {
	ex := func(k, v string) string { return npmMirror + exemption("exemptions", map[string]string{k: v}) }
	runLoadCases(t, []loadCase{
		{"no mirror", ex("mirror", ""), "m.toml:5:1: exemptions.mirror is required."},
		{"no package", ex("package", ""), "exemptions.package is required."},
		{"no version", ex("version", ""), "exemptions.version is required."},
		{"no owner", ex("owner", ""), "exemptions.owner is required."},
		{"no reason", ex("reason", ""), "exemptions.reason is required."},
		{"no expiry", ex("expires", ""), "exemptions.expires is required: an entry without an end would stay"},
		{"empty owner", ex("owner", `""`), "exemptions.owner must not be empty."},
		{"blank owner", ex("owner", `" "`), "m.toml:9:9: exemptions.owner must not be empty."},
		{"blank reason", ex("reason", `"\t"`), "exemptions.reason must not be empty."},
		{"blank release owner", releasesOn + npmMirror + exemption("malware_releases", map[string]string{"owner": `" "`}),
			"malware_releases.owner must not be empty."},
		{"undefined mirror", ex("mirror", `"pypi"`),
			"m.toml:6:10: exemptions.mirror names a mirror that the file does not define."},
		{"version range", ex("version", `">=1.0"`), "exemptions.version must be one exact version"},
		{"version pattern", ex("version", `"1.*"`), "exemptions.version must be one exact version"},
		{"package prefix", ex("package", `"undici*"`), "exemptions.package must be one exact package name"},
		{"package outside ASCII", ex("package", `"und\u0456ci"`), "the package name has a character outside ASCII."},
		{"date only", ex("expires", `"2026-12-07"`), `exemptions.expires must be a time with a zone`},
		{"toml date", ex("expires", "2026-12-07T00:00:00Z"), "dates and times are not supported."},
		{"expires integer", ex("expires", "1"), "expires is an integer and must be a string."},
		{"unknown key", npmMirror + exemption("exemptions", nil) + "until = \"x\"", "m.toml:12:1: unknown key."},
		{"twice", npmMirror + exemption("exemptions", nil) + exemption("exemptions", nil),
			"m.toml:12:1: the entry is listed twice in [[exemptions]]. Remove one."},
		{"exemptions as table", "[exemptions]", "exemptions is a table and must be a list of tables."},
		{"release while off", npmMirror + exemption("malware_releases", nil),
			"m.toml:5:1: [[malware_releases]] needs allow_malware_release = true under [policy]."},
		{"release without owner", releasesOn + npmMirror + exemption("malware_releases", map[string]string{"owner": ""}),
			"malware_releases.owner is required."},
		{"release of a range", releasesOn + npmMirror + exemption("malware_releases", map[string]string{"version": `"1 - 2"`}),
			"malware_releases.version must be one exact version"},
		{"pin without package", npmMirror + "[[pins]]\nmirror = \"m\"", "pins.package is required."},
		{"pin undefined mirror", "[[pins]]\nmirror = \"m\"\npackage = \"a\"", "pins.mirror names a mirror that"},
		{"pin bad version", npmMirror + "[[pins]]\nmirror = \"m\"\npackage = \"a\"\nversion = \"~1\"", "pins.version must"},
		{"pin twice", npmMirror + "[[pins]]\nmirror = \"m\"\npackage = \"a\"\n[[pins]]\nmirror = \"m\"\npackage = \"a\"",
			"the entry is listed twice in [[pins]]."},
		{"pin off mirror", npmMirror + "[mirrors.m.cache]\nmode = \"off\"\n[[pins]]\nmirror = \"m\"\npackage = \"a\"",
			`pins.mirror names a mirror whose cache.mode is "off"`},
		{"pin with global off", "[cache]\nmode = \"off\"\n" + npmMirror + "[[pins]]\nmirror = \"m\"\npackage = \"a\"",
			`whose cache.mode is "off"`},
		{"pin unknown key", npmMirror + "[[pins]]\nmirror = \"m\"\npackage = \"a\"\nreason = \"r\"", "unknown key."},
	})
}

func TestLoadListValues(t *testing.T) {
	s := mustLoad(t, releasesOn+npmMirror+exemption("exemptions", nil)+
		exemption("malware_releases", map[string]string{"package": `"example-tool"`, "version": `"1.4.2"`})+
		"[[pins]]\nmirror = \"m\"\npackage = \"left-pad\"\n"+
		"[[pins]]\nmirror = \"m\"\npackage = \"left-pad\"\nversion = \"1.3.0\"\n")
	e := s.Exemptions[0]
	want := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	if e.Mirror != "m" || e.Package != "undici" || e.Version != "8.14.1" || e.Owner != "alice" || !e.Expires.Equal(want) {
		t.Errorf("exemption = %+v", e)
	}
	if s.MalwareReleases[0].Package != "example-tool" || len(s.Pins) != 2 || s.Pins[0].Version != "" ||
		s.Pins[1].Version != "1.3.0" {
		t.Errorf("releases = %+v, pins = %+v", s.MalwareReleases, s.Pins)
	}
}

func TestLoadOIDCAndAuth(t *testing.T) {
	const issuer = "[oidc]\nissuer = \"https://login.example.com/\"\nclient_id = \"mirror\"\n"
	const urls = "[user]\npublic_url = \"https://mirror.example.com\"\n[admin]\npublic_url = \"https://127.0.0.1:4477\"\n"
	const roles = "[oidc.role_map]\n\"mirror-admins\" = \"admin\"\n"
	runLoadCases(t, []loadCase{
		{"key without issuer", "[oidc]\nclient_id = \"mirror\"",
			"m.toml:3:13: oidc.client_id needs oidc.issuer: OIDC login is off until the issuer is set."},
		{"unknown key", "[oidc]\nclient = \"mirror\"", "m.toml:3:1: unknown key."},
		{"http issuer", urls + "[oidc]\nissuer = \"http://login.example.com/\"\nclient_id = \"m\"\n" + roles,
			"oidc.issuer must be an https URL."},
		{"empty issuer", urls + "[oidc]\nissuer = \"\"\nclient_id = \"m\"\n" + roles, "oidc.issuer must be a URL such"},
		{"no client id", urls + "[oidc]\nissuer = \"https://login.example.com/\"\n" + roles,
			"oidc.issuer is set and client_id is not."},
		{"no role map", urls + issuer, "oidc.issuer is set and [oidc.role_map] has no entry."},
		{"empty role map", urls + issuer + "[oidc.role_map]\n", "[oidc.role_map] has no entry."},
		{"unknown role", urls + issuer + "[oidc.role_map]\n\"ops\" = \"operator\"",
			`unknown role in [oidc.role_map]. Use "reader", "developer", "security-admin", or "admin".`},
		{"role not a string", urls + issuer + "[oidc.role_map]\nops = 1", `m.toml:10:7: a role in [oidc.role_map] must be a string such as "admin".`},
		{"no openid", urls + issuer + roles + "[oidc]\n", "the table is defined twice"},
		{"scopes without openid", urls + issuer + "scopes = [\"email\"]\n" + roles, `oidc.scopes must contain "openid".`},
		{"scope twice", urls + issuer + "scopes = [\"openid\", \"openid\"]\n" + roles, "must hold each scope once"},
		{"empty claim", urls + issuer + "role_claim = \"\"\n" + roles, "oidc.role_claim must be the name of a claim"},
		{"private host other", urls + issuer + "private_host = \"login.example.org\"\n" + roles,
			"oidc.private_host must be the host of issuer, written again exactly"},
		{"ca without host", urls + issuer + "ca_file = \"/etc/ca.pem\"\n" + roles,
			"oidc.ca_file needs private_host, the exact host of issuer."},
		{"client secret value", urls + issuer + "client_secret = \"s3cret\"\n" + roles,
			"m.toml:9:17: oidc.client_secret must be a reference (file: or env:). Move the value to a file, name the file."},
		{"no public url", issuer + roles, "oidc.issuer is set and user.public_url is not, while the user web UI is on."},
		{"no admin public url", "[user]\npublic_url = \"https://a\"\n" + issuer + roles, "admin.public_url is not"},
		{"token expiry above max", "[auth]\ntoken_expiry = \"400d\"", `auth.token_expiry must not be longer than`},
		{"max expiry too long", "[auth]\ntoken_max_expiry = \"366d\"", `auth.token_max_expiry must be at most "365d".`},
		{"max below default expiry", "[auth]\ntoken_max_expiry = \"30d\"",
			`auth.token_max_expiry is shorter than auth.token_expiry, "90d". Set token_expiry too.`},
		{"expiry too short", "[auth]\ntoken_expiry = \"12h\"", `auth.token_expiry must be at least "1d".`},
		{"overlap", "[auth]\ntoken_rotation_overlap = \"8d\"", `auth.token_rotation_overlap must be at most "7d".`},
		{"session short", "[auth]\nmax_session_age = \"10m\"", `auth.max_session_age must be at least "15m".`},
		{"session long", "[auth]\nmax_session_age = \"13h\"", `auth.max_session_age must be at most "12h".`},
		{"idle short", "[auth]\nidle_timeout = \"1m\"", `auth.idle_timeout must be at least "5m".`},
		{"idle long", "[auth]\nidle_timeout = \"31m\"", `auth.idle_timeout must be at most "30m".`},
		{"password short", "[auth]\npassword_min_length = 14", "auth.password_min_length must be from 15 to 128."},
		{"password long", "[auth]\npassword_min_length = 129", "auth.password_min_length must be from 15 to 128."},
		{"local accounts string", "[auth]\nlocal_accounts = \"no\"", "is a string and must be a boolean."},
		{"unknown auth key", "[auth]\nsession = \"1h\"", "m.toml:3:1: unknown key."},
		{"feed zero", "[feed]\nmax_age = \"0\"", `feed.max_age must be at least "1m".`},
		{"feed unknown key", "[feed]\nage = \"1h\"", "unknown key."},
		{"feed archive small", "[feed]\nmax_archive_size = \"10MB\"", `feed.max_archive_size must be at least "100MB".`},
		{"feed changed zero", "[feed]\nmax_changed_records = 0", "feed.max_changed_records must be from 1 to 1000000."},
		{"update string", "[update]\ncheck = \"no\"", "check is a string and must be a boolean."},
		{"alerts kept too short", "[alerts]\nkeep_ended = \"29d\"", `alerts.keep_ended must be at least "30d".`},
		{"alerts unknown key", "[alerts]\nkeep = \"30d\"", "unknown key."},
	})
	s := mustLoad(t, urls+issuer+"client_secret = \"env:MIRROR_OIDC_CLIENT_SECRET\"\n"+
		"private_host = \"login.example.com\"\nprivate_host_reason = \"internal provider\"\n"+
		"private_host_owner = \"bob\"\nca_file = \"/etc/ca.pem\"\nscopes = [\"openid\", \"groups\"]\n"+
		roles+"\"mirror-security\" = \"security-admin\"\n[auth]\ntoken_expiry = \"30d\"\ntoken_max_expiry = \"30d\"\n"+
		"local_accounts = false\npassword_min_length = 20\n[feed]\nmax_age = \"12h\"\nmax_archive_size = \"2GiB\"\nmax_changed_records = 20\n[update]\ncheck = false\n"+
		"[alerts]\nkeep_ended = \"30d\"\n")
	o := s.OIDC
	if o.ClientSecret.String() != "env:MIRROR_OIDC_CLIENT_SECRET" || o.RoleMap["mirror-security"] != "security-admin" ||
		len(o.Scopes) != 2 || o.CAFile == "" {
		t.Errorf("oidc = %+v", o)
	}
	if s.Auth.TokenMaxExpiry != 30*day || s.Auth.LocalAccounts || s.Auth.PasswordMinLength != 20 ||
		s.Feed.MaxAge != 12*time.Hour || s.Feed.MaxArchiveSize != 2<<30 || s.Feed.MaxChangedRecords != 20 ||
		s.Update.Check || s.Alerts.KeepEnded != 30*day {
		t.Errorf("auth = %+v, feed = %+v, alerts = %+v", s.Auth, s.Feed, s.Alerts)
	}
	// With the web UIs off, OIDC needs no public_url.
	mustLoad(t, "[user]\nweb_ui = false\n[admin]\nweb_ui = false\n"+issuer+roles)
}

func TestLoadAPI(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"rate zero", "[api]\nrate_limit = 0", "api.rate_limit must be from 1 to 1000."},
		{"rate too high", "[api]\nrate_limit = 1001", "api.rate_limit must be from 1 to 1000."},
		{"rate string", "[api]\nrate_limit = \"20\"", "rate_limit is a string and must be an integer."},
		{"unknown api key", "[api]\nburst = 100", "m.toml:3:1: unknown key."},
	})
	for _, c := range []struct {
		file string
		want int
	}{{"", 20}, {"[api]\nrate_limit = 1", 1}, {"[api]\nrate_limit = 1000", 1000}} {
		if got := mustLoad(t, c.file).API.RateLimit; got != c.want {
			t.Errorf("%q: rate_limit = %d, want %d", c.file, got, c.want)
		}
	}
}
