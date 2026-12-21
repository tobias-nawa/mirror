// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The pairs of the keys that open a strict default, as the cases below write them.
const (
	pullPair     = "pull_without_token_reason = \"lab\"\npull_without_token_owner = \"bob\"\n"
	hostPair     = "upstream_private_host_reason = \"internal\"\nupstream_private_host_owner = \"bob\"\n"
	externalPair = "external_sources_reason = \"a pinned git commit\"\nexternal_sources_owner = \"alice\"\n"
	cargoMirror  = "[mirrors.c]\ntype = \"cargo\"\nupstream = \"https://index.crates.io/\"\n"
	pypiMirror   = "[mirrors.p]\ntype = \"pypi\"\nupstream = \"https://pypi.org/simple/\"\n"
	ociMirror    = "[mirrors.d]\ntype = \"oci\"\nupstream = \"https://registry-1.docker.io/\"\n"
)

const openedWithout = "opens a strict default without "

func TestLoadOpenersNeedTheirPair(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"pull without token", npmMirror + "pull_without_token = true",
			"m.toml:5:22: mirrors.m.pull_without_token " + openedWithout +
				"pull_without_token_reason and pull_without_token_owner. Add both keys"},
		{"pull without token, reason only", npmMirror + "pull_without_token = true\npull_without_token_reason = \"lab\"",
			"m.toml:5:22: mirrors.m.pull_without_token " + openedWithout},
		{"pull without token, owner only", npmMirror + "pull_without_token = true\npull_without_token_owner = \"bob\"",
			"m.toml:5:22: mirrors.m.pull_without_token " + openedWithout},
		{"blank owner", npmMirror + "pull_without_token = true\npull_without_token_reason = \"lab\"\n" +
			"pull_without_token_owner = \" \"", "m.toml:7:28: mirrors.m.pull_without_token_owner must not be empty."},
		{"reason of the wrong type", npmMirror + "pull_without_token = true\npull_without_token_reason = 1\n" +
			"pull_without_token_owner = \"bob\"", "pull_without_token_reason is an integer and must be a string."},
		{"pair without the key", npmMirror + pullPair,
			"m.toml:5:29: mirrors.m.pull_without_token_reason is set and pull_without_token does not open its " +
				"default. Remove the key."},
		{"pair with the key off", npmMirror + "pull_without_token = false\n" + pullPair,
			"m.toml:7:28: mirrors.m.pull_without_token_owner is set and pull_without_token does not open"},
		{"private upstream host", "[mirrors.p]\ntype = \"npm\"\nupstream = \"https://npm.example.com/\"\n" +
			"upstream_private_host = \"npm.example.com\"",
			"m.toml:5:25: mirrors.p.upstream_private_host " + openedWithout + "upstream_private_host_reason"},
		{"plain http", "[mirrors.p]\ntype = \"npm\"\nupstream = \"http://npm.example.com/\"\n" +
			"upstream_private_host = \"npm.example.com\"\n" + hostPair + "upstream_plain_http = true",
			"m.toml:8:23: mirrors.p.upstream_plain_http " + openedWithout + "upstream_plain_http_reason"},
		{"the host pair does not cover plain http", "[mirrors.p]\ntype = \"npm\"\n" +
			"upstream = \"http://npm.example.com/\"\nupstream_private_host = \"npm.example.com\"\n" + hostPair +
			"upstream_plain_http = true\nreason = \"r\"", "m.toml:9:1: unknown key."},
		{"private identity provider", "[user]\npublic_url = \"https://a\"\n[admin]\npublic_url = \"https://b\"\n" +
			"[oidc]\nissuer = \"https://login.example.com/\"\nclient_id = \"m\"\nprivate_host = \"login.example.com\"\n" +
			"[oidc.role_map]\na = \"admin\"",
			"m.toml:9:16: oidc.private_host " + openedWithout + "private_host_reason and private_host_owner."},
		{"malware release", "[policy]\nallow_malware_release = true",
			"m.toml:3:25: policy.allow_malware_release " + openedWithout + "allow_malware_release_reason"},
		{"own approval", "[policy]\napprove_own_request = true",
			"m.toml:3:23: policy.approve_own_request " + openedWithout + "approve_own_request_reason"},
		{"dry run without an end", "[policy]\ndry_run = true\ndry_run_until = \"never\"\nreason = \"measure\"",
			"m.toml:4:17: policy.dry_run_until " + openedWithout + "dry_run_until_reason and dry_run_until_owner."},
		{"dry run end with a pair", "[types.npm.policy]\ndry_run = true\ndry_run_until = \"2026-12-31T00:00:00Z\"\n" +
			"reason = \"measure\"\ndry_run_until_reason = \"r\"",
			"m.toml:6:24: types.npm.policy.dry_run_until_reason is set and dry_run_until does not open its default."},
		{"pair at a level without its key", "[types.npm.policy]\nallow_malware_release_reason = \"r\"",
			"m.toml:3:32: types.npm.policy.allow_malware_release_reason is not allowed at this level."},
		{"external sources", npmMirror + "[mirrors.m.policy]\nexternal_sources = \"allow\"",
			"m.toml:6:20: mirrors.m.policy.external_sources " + openedWithout +
				"external_sources_reason and external_sources_owner."},
		{"external sources with the reason of the table", npmMirror +
			"[mirrors.m.policy]\nexternal_sources = \"allow\"\nreason = \"r\"",
			"m.toml:6:20: mirrors.m.policy.external_sources " + openedWithout},
		{"external sources on cargo", cargoMirror + "[mirrors.c.policy]\nexternal_sources = \"allow\"",
			"m.toml:6:20: mirrors.c.policy.external_sources " + openedWithout},
		{"external sources pair with block", npmMirror + "[mirrors.m.policy]\nexternal_sources = \"block\"\n" +
			externalPair, "m.toml:7:27: mirrors.m.policy.external_sources_reason is set and external_sources does not"},
		{"external sources value", npmMirror + "[mirrors.m.policy]\nexternal_sources = \"flag\"",
			`m.toml:6:20: mirrors.m.policy.external_sources must be "block" or "allow".`},
		{"external sources global", "[policy]\nexternal_sources = \"block\"",
			"m.toml:3:20: policy.external_sources is not allowed at this level."},
		{"external sources at the package type", "[types.npm.policy]\nexternal_sources = \"allow\"\n" + externalPair,
			"m.toml:3:20: types.npm.policy.external_sources is not allowed at this level."},
		{"external sources for a package", npmMirror + "[mirrors.m.packages.a.policy]\nexternal_sources = \"allow\"",
			"mirrors.m.packages.a.policy.external_sources is not allowed at this level."},
		{"external sources on pypi", pypiMirror + "[mirrors.p.policy]\nexternal_sources = \"allow\"\n" + externalPair,
			"m.toml:6:20: mirrors.p.policy.external_sources is not allowed: only the package types npm and cargo"},
		{"external sources pair on pypi", pypiMirror + "[mirrors.p.policy]\nexternal_sources_owner = \"alice\"",
			"m.toml:6:26: mirrors.p.policy.external_sources_owner is not allowed: only the package types npm and"},
	})
}

func TestLoadDryRunRefusedWithoutCooldown(t *testing.T) {
	const noCooldown = "has no cooldown, and a dry run changes only the cooldown. Remove the key."
	runLoadCases(t, []loadCase{
		{"rpm type", "[types.rpm.policy]\ndry_run = true\ndry_run_until = \"2026-12-31T00:00:00Z\"\nreason = \"r\"",
			"m.toml:3:11: types.rpm.policy.dry_run is not allowed: the package type rpm " + noCooldown},
		{"rpm type end", "[types.rpm.policy]\ndry_run_until = \"never\"",
			"m.toml:3:17: types.rpm.policy.dry_run_until is not allowed: the package type rpm " + noCooldown},
		{"rpm type pair", "[types.rpm.policy]\ndry_run_until_owner = \"bob\"",
			"m.toml:3:23: types.rpm.policy.dry_run_until_owner is not allowed: the package type rpm"},
		{"apt type", "[types.apt.policy]\ndry_run = false",
			"m.toml:3:11: types.apt.policy.dry_run is not allowed: the package type apt " + noCooldown},
		{"apk mirror", "[mirrors.k]\ntype = \"apk\"\nupstream = \"https://dl-cdn.alpinelinux.org/\"\n" +
			"[mirrors.k.policy]\ndry_run = true\ndry_run_until = \"never\"\nreason = \"r\"",
			"m.toml:6:11: mirrors.k.policy.dry_run is not allowed: the package type apk " + noCooldown},
		{"rpm mirror", "[mirrors.r]\ntype = \"rpm\"\nupstream = \"https://dl.fedoraproject.org/pub/\"\n" +
			"[mirrors.r.policy]\ndry_run_until = \"2026-12-31T00:00:00Z\"",
			"m.toml:6:17: mirrors.r.policy.dry_run_until is not allowed: the package type rpm " + noCooldown},
		{"pacman mirror", "[mirrors.a]\ntype = \"pacman\"\nupstream = \"https://geo.mirror.pkgbuild.com/\"\n" +
			"[mirrors.a.policy]\ndry_run = true", "the package type pacman " + noCooldown},
	})
	// The global dry run stays allowed: it does not apply to these types.
	s := mustLoad(t, "[policy]\ndry_run = true\ndry_run_until = \"2026-12-31T00:00:00Z\"\nreason = \"r\"\n"+ociMirror)
	if !*s.Policy.DryRun || s.Mirrors["d"].Policy.DryRun != nil {
		t.Errorf("global dry run = %v, mirror %v", *s.Policy.DryRun, s.Mirrors["d"].Policy.DryRun)
	}
}

func TestLoadOpenerValues(t *testing.T) {
	s := mustLoad(t, "[policy]\nallow_malware_release = true\nallow_malware_release_reason = \"false reports\"\n"+
		"allow_malware_release_owner = \"alice\"\napprove_own_request = true\napprove_own_request_reason = \"one admin\"\n"+
		"approve_own_request_owner = \"alice\"\n"+
		npmMirror+"pull_without_token = true\n"+pullPair+"[mirrors.m.policy]\nexternal_sources = \"allow\"\n"+externalPair+
		cargoMirror+pypiMirror+ociMirror)
	m, c := s.Mirrors["m"], s.Mirrors["c"]
	expect(t,
		check{"pull reason", m.PullWithoutTokenReason, "lab"},
		check{"pull owner", m.PullWithoutTokenOwner, "bob"},
		check{"external sources", m.Policy.ExternalSources, "allow"},
		check{"external reason", m.Policy.ExternalSourcesReason, "a pinned git commit"},
		check{"external owner", m.Policy.ExternalSourcesOwner, "alice"},
		check{"cargo default", c.Policy.ExternalSources, "block"},
		check{"pypi has no value", s.Mirrors["p"].Policy.ExternalSources, ""},
		check{"oci has no value", s.Mirrors["d"].Policy.ExternalSources, ""},
		check{"malware release owner", s.Policy.AllowMalwareReleaseOwner, "alice"},
		check{"own approval reason", s.Policy.ApproveOwnRequestReason, "one admin"},
		check{"FromFile", s.FromFile("mirrors.m.policy.external_sources_owner"), true},
	)
	lines := map[string]Line{}
	for _, l := range s.Lines() {
		lines[l.Key] = l
	}
	for key, want := range map[string]string{
		"mirrors.m.policy.external_sources":        `"allow" file`,
		"mirrors.m.policy.external_sources_reason": `"a pinned git commit" file`,
		"mirrors.c.policy.external_sources":        `"block" default`,
		"mirrors.m.pull_without_token_owner":       `"bob" file`,
	} {
		if l := lines[key]; l.Value+" "+l.Source != want {
			t.Errorf("%s = %+v, want %s", key, l, want)
		}
	}
	if _, ok := lines["mirrors.p.policy.external_sources"]; ok {
		t.Errorf("a pypi mirror shows external_sources")
	}
}

func TestRepositoryPublicURL(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"http with TLS", "[repository]\npublic_url = \"http://packages.example.com\"",
			"m.toml:3:14: repository.public_url is an http URL and repository.tls is \"mirror-ca\". Write https, the " +
				"scheme a package client uses for the port."},
		{"http behind a proxy", "[repository]\ntls = \"proxy\"\ntrusted_proxies = [\"192.0.2.5\"]\n" +
			"public_url = \"http://packages.example.com\"", "m.toml:5:14: repository.public_url is an http URL"},
		{"https without TLS", "[repository]\ntls = \"off\"\npublic_url = \"https://packages.example.com\"",
			"m.toml:4:14: repository.public_url is an https URL and repository.tls is \"off\"."},
		{"query", "[repository]\npublic_url = \"https://packages.example.com/?a=1\"",
			"m.toml:3:14: repository.public_url must be a URL without spaces, a query, or a fragment."},
		{"fragment", "[repository]\npublic_url = \"https://packages.example.com/#a\"", "a query, or a fragment."},
		{"user", "[repository]\npublic_url = \"https://u@a\"", "must not hold a user"},
		{"empty", "[repository]\npublic_url = \"\"", "m.toml:3:14: repository.public_url must be a URL such as"},
		{"unspecified IPv4", "[repository]\npublic_url = \"https://0.0.0.0:6477\"",
			"m.toml:3:14: repository.public_url has an IP address that is no server: unspecified, broadcast, or " +
				"multicast."},
		{"unspecified IPv6", "[repository]\npublic_url = \"https://[::]:6477\"", "m.toml:3:14: repository.public_url has an IP"},
		{"broadcast", "[repository]\npublic_url = \"https://255.255.255.255\"", "has an IP address that is no server"},
		{"IPv6 multicast", "[repository]\npublic_url = \"https://[ff02::1]\"", "has an IP address that is no server"},
		{"IPv4 multicast", "[repository]\npublic_url = \"https://224.0.0.1\"", "has an IP address that is no server"},
		{"dot dot segment", "[repository]\npublic_url = \"https://h/a/../b\"",
			`m.toml:3:14: repository.public_url has a "." or ".." segment in its path.`},
		{"encoded dot dot", "[repository]\npublic_url = \"https://h/%2e%2e\"", `has a "." or ".." segment`},
		{"dot segment", "[repository]\npublic_url = \"https://h/./b\"", `has a "." or ".." segment`},
		{"user port", "[user]\npublic_url = \"https://0.0.0.0\"", "m.toml:3:14: user.public_url has an IP address"},
		{"not a string", "[repository]\npublic_url = 1", "public_url is an integer and must be a string."},
	})
	tests := []struct {
		name, file, want string
	}{
		{"default", "", "https://localhost:6477"},
		{"set", "[repository]\npublic_url = \"https://packages.example.com/mirror\"\n",
			"https://packages.example.com/mirror"},
		{"dots inside a segment", "[repository]\npublic_url = \"https://192.0.2.10/a..b/...\"\n",
			"https://192.0.2.10/a..b/..."},
		{"http without TLS", "[repository]\ntls = \"off\"\npublic_url = \"http://packages.example.com:8080\"\n",
			"http://packages.example.com:8080"},
		{"first name and port", "[repository]\nport = 8443\n[tls]\nnames = [\"mirror.example.com\", \"a\"]\n",
			"https://mirror.example.com:8443"},
		{"IPv6 name", "[tls]\nnames = [\"::1\"]\n", "https://[::1]:6477"},
		{"derived without TLS", "[repository]\ntls = \"off\"\n[tls]\nnames = [\"192.0.2.10\"]\n",
			"http://192.0.2.10:6477"},
	}
	for _, tt := range tests {
		s := mustLoad(t, tt.file)
		if got := s.RepositoryURL(); got != tt.want {
			t.Errorf("%s: RepositoryURL = %q, want %q", tt.name, got, tt.want)
		}
		if l, ok := lineOf(s, "repository.public_url"); !ok || l.Value != `"`+tt.want+`"` {
			t.Errorf("%s: the line is %+v, want %q", tt.name, l, tt.want)
		}
	}
	if got := (&Settings{}).RepositoryURL(); got != "" {
		t.Errorf("RepositoryURL without names = %q", got)
	}
}

// TestOpenersMatchTheReference holds the keys of the table "Settings that open a strict default" of the config
// reference equal to the keys that the loader asks a reason and an owner for.
func TestOpenersMatchTheReference(t *testing.T) {
	ref := readDoc(t, "docs/use/config-reference.md")
	_, sec, ok := strings.Cut(ref, "\n## Settings that open a strict default\n")
	if !ok {
		t.Fatal("the reference has no section Settings that open a strict default")
	}
	sec, _, _ = strings.Cut(sec, "\n## ")
	key := regexp.MustCompile("`([^`]+)`")
	var got []string
	for _, line := range strings.Split(sec, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 3 || !strings.HasPrefix(line, "| `") {
			continue
		}
		for _, m := range key.FindAllStringSubmatch(cells[1], -1) {
			k := m[1]
			// The CA files use the pair of their host key, and a release entry has its own owner and reason. A
			// quoted text is a value, such as "never", and <key>_reason is a row of the table of the pairs.
			if strings.HasSuffix(k, "ca_file") || strings.HasPrefix(k, "[[") || strings.HasPrefix(k, `"`) ||
				strings.HasPrefix(k, "<key>") {
				continue
			}
			got = append(got, k)
		}
	}
	var want []string
	for _, k := range policyOpeners {
		want = append(want, "policy."+k)
	}
	for _, k := range mirrorOpeners {
		want = append(want, "mirrors.<name>."+k)
	}
	for _, k := range oidcOpeners {
		want = append(want, "oidc."+k)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the reference names %v, the loader %v", got, want)
	}
}

func TestPairBase(t *testing.T) {
	for in, want := range map[string]string{
		"pull_without_token_reason": "pull_without_token", "external_sources_owner": "external_sources",
		"reason": "reason", "cooldown_reason": "cooldown_reason", "owner": "owner", "dry_run_until": "dry_run_until",
	} {
		if got := pairBase(in); got != want {
			t.Errorf("pairBase(%q) = %q, want %q", in, got, want)
		}
	}
}
