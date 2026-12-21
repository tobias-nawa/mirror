// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"strings"
	"testing"
	"time"
)

// npmMirror is a mirror table that the cases below build on.
const npmMirror = "[mirrors.m]\ntype = \"npm\"\nupstream = \"https://registry.npmjs.org/\"\n"

func TestLoadPolicy(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"cooldown integer", "[policy]\ncooldown = 3", "m.toml:3:12: cooldown is an integer and must be a string."},
		{"cooldown without unit", "[policy]\ncooldown = \"3\"", `policy.cooldown must be a duration such as "3d"`},
		{"cooldown in weeks", "[policy]\ncooldown = \"3w\"", "policy.cooldown must be a duration"},
		{"cooldown with sign", "[policy]\ncooldown = \"-1d\"", "policy.cooldown must be a duration"},
		{"cooldown leading zero", "[policy]\ncooldown = \"03d\"", "policy.cooldown must be a duration"},
		{"cooldown overflow", "[policy]\ncooldown = \"999999999999d\"", "policy.cooldown must be a duration"},
		{"shorter global cooldown", "[policy]\ncooldown = \"1d\"",
			`m.toml:3:12: policy.cooldown is shorter than "3d", the cooldown of the level above, and the table has no reason.`},
		{"zero cooldown", "[policy]\ncooldown = \"0\"", `policy.cooldown is shorter than "3d"`},
		{"blank reason", "[policy]\nreason = \" \"", "policy.reason must not be empty."},
		{"dry run without end", "[policy]\ndry_run = true\nreason = \"r\"",
			`m.toml:3:11: policy.dry_run is true and dry_run_until is not set.`},
		{"dry run without reason", "[policy]\ndry_run = true\ndry_run_until = \"never\"",
			"policy.dry_run is true and the table has no reason."},
		{"end without dry run", "[policy]\ndry_run_until = \"never\"\nreason = \"r\"",
			"policy.dry_run_until is set without dry_run = true."},
		{"end with dry run false", "[policy]\ndry_run = false\ndry_run_until = \"never\"",
			"policy.dry_run_until is set without dry_run = true."},
		{"end not a time", "[policy]\ndry_run = true\ndry_run_until = \"tomorrow\"\nreason = \"r\"",
			"policy.dry_run_until must be a time with a zone"},
		{"end without zone", "[policy]\ndry_run = true\ndry_run_until = \"2026-12-31T00:00:00\"\nreason = \"r\"",
			"policy.dry_run_until must be a time with a zone"},
		{"install scripts global", "[policy]\ninstall_scripts = \"flag\"",
			"m.toml:3:19: policy.install_scripts is not allowed at this level."},
		{"allow global", "[[policy.allow]]\npackage = \"a\"\nreason = \"r\"", "policy.allow is not allowed at this level."},
		{"unknown policy key", "[policy]\ncooldwon = \"7d\"", "m.toml:3:1: unknown key."},
		{"malware switch at type level", "[types.npm.policy]\nallow_malware_release = true",
			"types.npm.policy.allow_malware_release is not allowed at this level."},
		{"serve namespaces at type level", "[types.npm.policy]\nserve_private_namespaces = []",
			"types.npm.policy.serve_private_namespaces is not allowed at this level."},
		{"oci cooldown", "[types.oci.policy]\ncooldown = \"3d\"",
			"types.oci.policy.cooldown is not allowed: the package type oci has no cooldown. Remove the key."},
		{"apt cooldown", "[types.apt.policy]\ncooldown = \"7d\"", "the package type apt has no cooldown."},
		{"pypi install scripts", "[types.pypi.policy]\ninstall_scripts = \"block\"",
			"types.pypi.policy.install_scripts is not allowed: only the package type npm has install scripts."},
		{"install scripts value", "[types.npm.policy]\ninstall_scripts = \"warn\"", `must be "flag" or "block".`},
		{"type shorter than default", "[types.npm.policy]\ncooldown = \"1d\"", `is shorter than "3d"`},
		{"type shorter than global", "[policy]\ncooldown = \"7d\"\n[types.npm.policy]\ncooldown = \"5d\"",
			`types.npm.policy.cooldown is shorter than "7d"`},
		{"allow prefix", "[[types.npm.policy.allow]]\npackage = \"a*\"\nreason = \"r\"",
			"m.toml:3:11: types.npm.policy.allow.package must be a package name without spaces; only a deny entry"},
		{"deny bare star", "[[types.npm.policy.deny]]\npackage = \"*\"\nreason = \"r\"", "deny.package must be a package"},
		{"deny inner star", "[[types.npm.policy.deny]]\npackage = \"a*b\"\nreason = \"r\"", "deny.package must be"},
		{"deny prefix with version", "[[types.npm.policy.deny]]\npackage = \"a*\"\nversion = \"1\"\nreason = \"r\"",
			"types.npm.policy.deny.version is not allowed with a prefix."},
		{"deny without reason", "[[types.npm.policy.deny]]\npackage = \"a\"",
			"m.toml:2:1: types.npm.policy.deny.reason is required."},
		{"deny blank reason", "[[types.npm.policy.deny]]\npackage = \"a\"\nreason = \" \"", "deny.reason must not be"},
		{"deny without package", "[[types.npm.policy.deny]]\nreason = \"r\"", "deny.package is required."},
		{"deny range", "[[types.npm.policy.deny]]\npackage = \"a\"\nversion = \"^1.0\"\nreason = \"r\"",
			"deny.version must be one exact version"},
		{"deny empty version", "[[types.npm.policy.deny]]\npackage = \"a\"\nversion = \"\"\nreason = \"r\"",
			"deny.version must be one exact version"},
		{"deny look-alike letter", "[[types.npm.policy.deny]]\npackage = \"l\u0435ft-pad\"\nreason = \"r\"",
			"m.toml:3:11: types.npm.policy.deny.package has a character outside ASCII."},
		{"allow look-alike letter", "[[types.npm.policy.allow]]\npackage = \"caf\u00e9\"\nreason = \"r\"",
			"types.npm.policy.allow.package has a character outside ASCII."},
		{"deny space in name", "[[types.npm.policy.deny]]\npackage = \"a b\"\nreason = \"r\"", "deny.package must"},
		{"deny unknown key", "[[types.npm.policy.deny]]\npackage = \"a\"\nreason = \"r\"\nversions = \"1\"",
			"m.toml:5:1: unknown key. Fix the key"},
		{"allow as a list", "[types.npm.policy]\nallow = [\"x\"]", "allow is a list of strings and must be a list of"},
	})
}

func TestLoadTypesAndCache(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"unknown type", "[types.deb]", "m.toml:2:1: unknown package type in [types]. Use one of go, pypi, npm"},
		{"type table as key", "[types]\nnpm = 1", "npm is an integer and must be a table."},
		{"unknown type key", "[types.npm]\nnamespaces = []", "m.toml:3:1: unknown key."},
		{"namespace twice", "[types.npm]\nprivate_namespaces = [\"a*\", \"a*\"]", "private_namespaces names an entry twice"},
		{"namespace star", "[types.npm]\nprivate_namespaces = [\"*\"]", "types.npm.private_namespaces must hold package"},
		{"namespace with space", "[types.npm]\nprivate_namespaces = [\"a b\"]", "private_namespaces must hold"},
		{"namespace outside ASCII", "[types.npm]\nprivate_namespaces = [\"@\u0435xample/*\"]",
			"the package name has a character outside ASCII."},
		{"cache key at type level", "[types.npm.cache]\nmode = \"keep\"",
			"m.toml:3:8: types.npm.cache.mode is not allowed at this level."},
		{"global key at mirror level", npmMirror + "[mirrors.m.cache]\nmin_free_disk = \"5%\"",
			"mirrors.m.cache.min_free_disk is not allowed at this level."},
		{"cache mode", "[cache]\nmode = \"auto\"", `cache.mode must be "on", "off", or "keep".`},
		{"size without unit", "[cache]\nmax_size = \"50\"", `cache.max_size must be a size such as "50GB"`},
		{"size in kB", "[cache]\nmax_size = \"500kB\"", "cache.max_size must be a size"},
		{"size zero", "[cache]\nmax_artifact_size = \"0MB\"", `cache.max_artifact_size must be at least "1MB".`},
		{"size below oci", "[cache]\nmax_size = \"5GB\"",
			`m.toml:3:12: cache.max_size, "5GB", is smaller than the cache.max_artifact_size of the package type oci, "10GB".`},
		{"type size above max", "[types.npm.cache]\nmax_artifact_size = \"60GB\"",
			`m.toml:3:21: cache.max_size, "50GB", is smaller than the cache.max_artifact_size of the package type npm`},
		{"mirror size below artifact", npmMirror + "[mirrors.m.cache]\nmax_size = \"100MB\"",
			`m.toml:6:12: the cache.max_size of the mirror m, "100MB", is smaller than its cache.max_artifact_size, "500MB".`},
		{"max unused", "[cache]\nmax_unused = \"12h\"", `cache.max_unused must be at least "1d".`},
		{"free disk zero", "[cache]\nmin_free_disk = \"0%\"", `cache.min_free_disk must be a percent from "1%" to "90%".`},
		{"free disk 95", "[cache]\nmin_free_disk = \"95%\"", "cache.min_free_disk must be a percent"},
		{"free disk 100", "[cache]\nmin_free_disk = \"100%\"", "cache.min_free_disk must be a percent"},
		{"free disk number", "[cache]\nmin_free_disk = \"10\"", "cache.min_free_disk must be a percent"},
		{"ttl too long", "[cache]\nmetadata_ttl = \"2d\"", `cache.metadata_ttl must be at most "1d".`},
		{"stale too long", "[cache]\nstale_if_down = \"8d\"", `cache.stale_if_down must be at most "7d".`},
		{"scrub off", "[cache]\nscrub_interval = \"0\"", `cache.scrub_interval must be at least "1d".`},
		{"scrub too rare", "[cache]\nscrub_interval = \"31d\"", `cache.scrub_interval must be at most "30d".`},
		{"scrub rate zero", "[cache]\nscrub_rate = \"0MB\"", `cache.scrub_rate must be at least "1MB".`},
		{"unknown cache key", "[cache]\nsize = \"1GB\"", "m.toml:3:1: unknown key."},
	})
}

func TestLoadPolicyValues(t *testing.T) {
	s := mustLoad(t, `
[policy]
cooldown = "7d"
dry_run = true
dry_run_until = "2026-12-31T00:00:00Z"
reason = "see what 7 days would block"
allow_malware_release = true
allow_malware_release_reason = "the feed reports false positives for our build tools"
allow_malware_release_owner = "alice"
approve_own_request = true
approve_own_request_reason = "one admin"
approve_own_request_owner = "alice"

[types.pypi.policy]
cooldown = "14d"

[types.npm]
private_namespaces = ["@example-corp/*", "example-corp-billing"]

[types.npm.policy]
install_scripts = "block"
dry_run = true
dry_run_until = "never"
dry_run_until_reason = "measure first"
dry_run_until_owner = "bob"
reason = "measure first"

[[types.npm.policy.deny]]
package = "event-stream"
version = "3.3.6"
reason = "GHSA-mh6f-8j2x-4483"

[[types.npm.policy.deny]]
package = "evil-*"
reason = "a prefix"

[[types.npm.policy.allow]]
package = "left-pad"
reason = "reviewed"

[cache]
max_size = "200GB"
min_free_disk = "20%"
stale_if_down = "24h"
max_artifact_size = "2GB"

[types.oci.cache]
max_artifact_size = "10GiB"
metadata_ttl = "0"
`)
	p, npm := s.Policy, s.Types["npm"]
	expect(t,
		check{"policy.cooldown", *p.Cooldown, 7 * day},
		check{"policy.dry_run", *p.DryRun, true},
		check{"policy.dry_run_until", p.DryRunUntil.Time.Year(), 2026},
		check{"policy.allow_malware_release", *p.AllowMalwareRelease, true},
		check{"policy.approve_own_request", *p.ApproveOwnRequest, true},
		check{"install_scripts", npm.Policy.InstallScripts, "block"},
		check{"dry_run_until never", npm.Policy.DryRunUntil.Never, true},
		check{"dry_run_until owner", npm.Policy.DryRunUntilOwner, "bob"},
		check{"allow_malware_release reason", p.AllowMalwareReleaseReason,
			"the feed reports false positives for our build tools"},
		check{"approve_own_request owner", p.ApproveOwnRequestOwner, "alice"},
		check{"deny", npm.Policy.Deny[1].Package, "evil-*"},
		check{"allow version", npm.Policy.Allow[0].Version, ""},
		check{"private namespaces", npm.PrivateNamespaces, []string{"@example-corp/*", "example-corp-billing"}},
		check{"pypi cooldown", *s.Types["pypi"].Policy.Cooldown, 14 * day},
		check{"go cooldown", s.Types["go"].Policy.Cooldown, (*time.Duration)(nil)},
		check{"cache.max_size", *s.Cache.MaxSize, 200 * gB},
		check{"cache.min_free_disk", *s.Cache.MinFreeDisk, Percent(20)},
		check{"cache.stale_if_down", *s.Cache.StaleIfDown, 24 * time.Hour},
		check{"oci max_artifact_size", *s.Types["oci"].Cache.MaxArtifactSize, Size(10 << 30)},
		check{"oci metadata_ttl", *s.Types["oci"].Cache.MetadataTTL, time.Duration(0)},
		check{"npm artifact limit", s.artifactLimit("npm", nil), 2 * gB},
		check{"oci artifact limit", s.artifactLimit("oci", nil), Size(10 << 30)},
		check{"FromFile deny", s.FromFile(`types.npm.policy.deny[1].package`), true},
		check{"FromFile go cooldown", s.FromFile("types.go.policy.cooldown"), false},
	)
}

func TestLoadPolicyLongerCooldownNeedsNoReason(t *testing.T) {
	s := mustLoad(t, "[policy]\ncooldown = \"30d\"\n[types.npm.policy]\ncooldown = \"30d\"\n"+npmMirror+
		"[mirrors.m.packages.\"left-pad\".policy]\ncooldown = \"60d\"\n")
	if got := *s.Mirrors["m"].Packages["left-pad"].Cooldown; got != 60*day {
		t.Errorf("package cooldown = %v", got)
	}
	if strings.Contains(strings.Join(lineKeys(s), " "), "reason") {
		t.Errorf("a reason appears that the file does not set")
	}
}

func lineKeys(s *Settings) []string {
	var keys []string
	for _, l := range s.Lines() {
		if l.Source == "file" {
			keys = append(keys, l.Key)
		}
	}
	return keys
}

// TestMalwareReleaseMaxLifetime: the longest lifetime of a release through the API is 7 days by default, 1 hour to
// 90 days, and set for the whole installation only (decision 0077).
func TestMalwareReleaseMaxLifetime(t *testing.T) {
	if got := *Defaults().Policy.MalwareReleaseMaxLifetime; got != 7*day {
		t.Errorf("default %v", got)
	}
	for in, want := range map[string]time.Duration{"1h": time.Hour, "2d": 2 * day, "90d": 90 * day} {
		s := mustLoad(t, "[policy]\nmalware_release_max_lifetime = \""+in+"\"")
		if *s.Policy.MalwareReleaseMaxLifetime != want {
			t.Errorf("%s: %v", in, *s.Policy.MalwareReleaseMaxLifetime)
		}
	}
	runLoadCases(t, []loadCase{
		{"too short", "[policy]\nmalware_release_max_lifetime = \"59m\"", "policy.malware_release_max_lifetime"},
		{"too long", "[policy]\nmalware_release_max_lifetime = \"91d\"", "policy.malware_release_max_lifetime"},
		{"on a mirror", npmMirror + "[mirrors.m.policy]\nmalware_release_max_lifetime = \"1d\"",
			"policy.malware_release_max_lifetime is not allowed at this level."},
		{"on a package type", "[types.npm.policy]\nmalware_release_max_lifetime = \"1d\"",
			"policy.malware_release_max_lifetime is not allowed at this level."},
	})
}

// TestExemptionMaxLifetime: the longest lifetime of an exemption is 30 days by default, 1 hour to 365 days, and set
// for the whole installation only (decision 0071).
func TestExemptionMaxLifetime(t *testing.T) {
	if got := *Defaults().Policy.ExemptionMaxLifetime; got != 30*day {
		t.Errorf("default %v", got)
	}
	for in, want := range map[string]time.Duration{"1h": time.Hour, "7d": 7 * day, "365d": 365 * day} {
		s := mustLoad(t, "[policy]\nexemption_max_lifetime = \""+in+"\"")
		if *s.Policy.ExemptionMaxLifetime != want {
			t.Errorf("%s: %v", in, *s.Policy.ExemptionMaxLifetime)
		}
	}
	runLoadCases(t, []loadCase{
		{"too short", "[policy]\nexemption_max_lifetime = \"59m\"", "policy.exemption_max_lifetime"},
		{"too long", "[policy]\nexemption_max_lifetime = \"366d\"", "policy.exemption_max_lifetime"},
		{"on a mirror", npmMirror + "[mirrors.m.policy]\nexemption_max_lifetime = \"7d\"",
			"policy.exemption_max_lifetime is not allowed at this level."},
	})
}
