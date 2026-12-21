// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"strings"
	"testing"
	"time"
)

func TestPackageType(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ecosystem, want string
		ok              bool
	}{
		{"Go", "go", true},
		{"PyPI", "pypi", true},
		{"npm", "npm", true},
		{"crates.io", "cargo", true},
		{"Maven", "maven", true},
		{"Maven:https://maven.google.com", "maven", true},
		{"NuGet", "nuget", true},
		{"go", "", false},
		{"pypi", "", false},
		{"NPM", "", false},
		{"Maven2", "", false},
		{"npm:", "", false},
		{"RubyGems", "", false},
		{"Debian:12", "", false},
		{"Ubuntu:22.04:LTS", "", false},
		{"Alpine:v3.20", "", false},
		{"Red Hat", "", false},
		{"Root:npm", "", false},
		{"Echo:PyPI", "", false},
		{"", "", false},
	}
	for _, tt := range tests {
		got, ok := PackageType(tt.ecosystem)
		if got != tt.want || ok != tt.ok {
			t.Errorf("PackageType(%q) = %q, %v; want %q, %v", tt.ecosystem, got, ok, tt.want, tt.ok)
		}
	}
}

func TestMalware(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	two := `"affected":[{"package":{"ecosystem":"npm","name":"a"},"versions":["1"]},` +
		`{"package":{"ecosystem":"RubyGems","name":"b"},"versions":["1"]},` +
		`{"ranges":[{"type":"GIT","repo":"r","events":[{"introduced":"0"}]}]},` +
		`{"package":{"ecosystem":"Maven:https://maven.google.com","name":"g:a"},"versions":["2"]}]`
	tests := []struct {
		name  string
		data  []byte
		types []string
	}{
		{"one npm entry", rec(affected("npm", "chalk", `"versions":["5.6.1"]`)), []string{"npm"}},
		{"unmapped and package-less entries are skipped", rec(two), []string{"npm", "maven"}},
		{"vulnerability record", []byte(`{"id":"GHSA-1","modified":"2025-01-01T00:00:00Z",` +
			affected("npm", "a", `"versions":["1"]`) + `}`), nil},
		{"prefix in lower case", []byte(`{"id":"mal-1","modified":"2025-01-01T00:00:00Z",` +
			affected("npm", "a", `"versions":["1"]`) + `}`), nil},
		{"withdrawn before now", rec(`"withdrawn":"2026-12-18T11:59:59Z"`, affected("npm", "a")), nil},
		{"withdrawn at now", rec(`"withdrawn":"2026-12-18T12:00:00Z"`, affected("npm", "a")), nil},
		{"withdrawn after now", rec(`"withdrawn":"2026-12-18T12:00:01Z"`, affected("npm", "a")), []string{"npm"}},
		{"no affected", rec(), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := ParseRecord(tt.data)
			if err != nil {
				t.Fatal(err)
			}
			got := r.Malware(now)
			if len(got) != len(tt.types) {
				t.Fatalf("got %d entries, want %d: %+v", len(got), len(tt.types), got)
			}
			for i, e := range got {
				if e.Type != tt.types[i] || e.ID != r.ID || !e.Modified.Equal(r.Modified) {
					t.Errorf("entry %d = %+v, want type %s", i, e, tt.types[i])
				}
			}
		})
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		members []string
		version string
		want    Status
	}{
		{"listed version", []string{`"versions":["5.6.1"]`}, "5.6.1", Reported},
		{"other version", []string{`"versions":["5.6.1"]`}, "5.6.2", NotReported},
		{"npm version that does not parse", []string{`"versions":["1.0.0"]`}, "v1.0.0", NotEvaluated},
		{"listed version that does not parse", []string{`"versions":["1.0"]`}, "2.0.0", NotEvaluated},
		{"listed version that does not parse, equal bytes", []string{`"versions":["1.0"]`}, "1.0", Reported},
		{"no versions and no ranges", nil, "1.0.0", NotEvaluated},
		{"SEMVER from 0", []string{ranges("SEMVER", "introduced:0")}, "anything", Reported},
		{"ECOSYSTEM from 0", []string{ranges("ECOSYSTEM", "introduced:0")}, "1.0.post1", Reported},
		{"GIT from 0", []string{ranges("GIT", "introduced:0")}, "1.0", Reported},
		{"from 0 with an infinite limit", []string{ranges("ECOSYSTEM", "introduced:0", "limit:*")}, "1", Reported},
		{"ECOSYSTEM with a fix", []string{ranges("ECOSYSTEM", "introduced:0", "fixed:1.0")}, "2.0", NotEvaluated},
		{"ECOSYSTEM from 1.0", []string{ranges("ECOSYSTEM", "introduced:1.0")}, "0.1", NotEvaluated},
		{"ECOSYSTEM range but listed", []string{`"versions":["0.5"]`, ranges("ECOSYSTEM", "introduced:0", "fixed:1.0")}, "0.5", Reported},
		{"GIT with a fix", []string{ranges("GIT", "introduced:0", "fixed:abc")}, "1.0", NotEvaluated},
		{"SEMVER with a finite limit", []string{ranges("SEMVER", "introduced:0", "limit:2.0.0")}, "1.0.0", Reported},
		{"SEMVER above a finite limit", []string{ranges("SEMVER", "introduced:0", "limit:2.0.0")}, "2.0.0", NotReported},
		{"SEMVER below one of two limits", []string{ranges("SEMVER", "introduced:0", "limit:1.0.0", "limit:3.0.0")}, "2.0.0", Reported},
		{"SEMVER below introduced", []string{ranges("SEMVER", "introduced:1.0.0", "fixed:2.0.0")}, "0.9.9", NotReported},
		{"SEMVER at introduced", []string{ranges("SEMVER", "introduced:1.0.0", "fixed:2.0.0")}, "1.0.0", Reported},
		{"SEMVER pre-release inside", []string{ranges("SEMVER", "introduced:1.0.0", "fixed:2.0.0")}, "2.0.0-rc.1", Reported},
		{"SEMVER pre-release before introduced", []string{ranges("SEMVER", "introduced:1.0.0", "fixed:2.0.0")}, "1.0.0-rc.1", NotReported},
		{"SEMVER at fixed", []string{ranges("SEMVER", "introduced:1.0.0", "fixed:2.0.0")}, "2.0.0", NotReported},
		{"SEMVER build metadata ignored", []string{ranges("SEMVER", "introduced:1.0.0", "fixed:2.0.0")}, "2.0.0+build.5", NotReported},
		{"SEMVER at last_affected", []string{ranges("SEMVER", "introduced:0", "last_affected:1.2.3")}, "1.2.3", Reported},
		{"SEMVER above last_affected", []string{ranges("SEMVER", "introduced:0", "last_affected:1.2.3")}, "1.2.4", NotReported},
		{"SEMVER open from 99.0.0", []string{ranges("SEMVER", "introduced:99.0.0")}, "100.0.0", Reported},
		{"SEMVER open from 99.0.0, below", []string{ranges("SEMVER", "introduced:99.0.0")}, "1.0.0", NotReported},
		{"SEMVER two windows, second", []string{ranges("SEMVER", "introduced:1.0.0", "fixed:1.1.0", "introduced:2.0.0", "fixed:2.1.0")}, "2.0.5", Reported},
		{"SEMVER two windows, between", []string{ranges("SEMVER", "introduced:1.0.0", "fixed:1.1.0", "introduced:2.0.0", "fixed:2.1.0")}, "1.5.0", NotReported},
		{"SEMVER events out of order", []string{ranges("SEMVER", "fixed:2.1.0", "introduced:2.0.0", "fixed:1.1.0", "introduced:1.0.0")}, "1.0.5", Reported},
		{"SEMVER zero after a fix in the record", []string{ranges("SEMVER", "fixed:1.0.0", "introduced:0")}, "1.5.0", NotReported},
		{"SEMVER asked version with v", []string{ranges("SEMVER", "introduced:1.0.0")}, "v1.0.0", NotEvaluated},
		{"SEMVER event that does not parse", []string{ranges("SEMVER", "introduced:1.0", "fixed:2.0")}, "1.5.0", NotEvaluated},
		{"SEMVER limit that does not parse", []string{ranges("SEMVER", "introduced:0", "limit:2")}, "1.0.0", NotEvaluated},
		{"listed wins over a range not evaluated", []string{`"versions":["1.0"]`, ranges("ECOSYSTEM", "introduced:2")}, "1.0", Reported},
		{"later range reports", []string{`"ranges":[` +
			`{"type":"ECOSYSTEM","events":[{"introduced":"5"}]},` +
			`{"type":"SEMVER","events":[{"introduced":"1.0.0"}]}]`}, "1.2.0", Reported},
		{"later range not evaluated", []string{`"ranges":[` +
			`{"type":"SEMVER","events":[{"introduced":"3.0.0"}]},` +
			`{"type":"ECOSYSTEM","events":[{"introduced":"5"}]}]`}, "1.2.0", NotEvaluated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := ParseRecord(rec(affected("npm", "a", tt.members...)))
			if err != nil {
				t.Fatal(err)
			}
			entries := r.Malware(time.Now())
			if len(entries) != 1 {
				t.Fatalf("got %d entries", len(entries))
			}
			if got := entries[0].Check(tt.version); got != tt.want {
				t.Errorf("Check(%q) = %d, want %d", tt.version, got, tt.want)
			}
		})
	}
}

func TestCheckVersionKeys(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ecosystem, listed, asked string
		want                     Status
	}{
		{"Go", "1.2.3", "v1.2.3", Reported},
		{"Go", "2.0.0+incompatible", "v2.0.0+incompatible", Reported},
		{"Go", "1.2.3", "v1.2.4", NotReported},
		{"Go", "1.2.3", "v1.2", NotEvaluated},
		{"npm", "1.0.0", "1.0.0+foo", Reported},
		{"npm", "1.0.0-beta", "1.0.0-Beta", NotReported},
		{"crates.io", "1.0.0", "1.0.0+foo", Reported},
		{"crates.io", "1.0.0+a", "1.0.0+b", Reported},
		{"NuGet", "1.0.0-Beta", "1.0.0-beta", Reported},
		{"NuGet", "1.0.0", "1.0", Reported},
		{"NuGet", "1.0.0", "1", Reported},
		{"NuGet", "1.0.0", "1.0.0.0", Reported},
		{"NuGet", "1.0.0.1", "1.0.0", NotReported},
		{"NuGet", "1.01.1", "1.1.1", Reported},
		{"NuGet", "1.0.7", "1.0.7+r3456", Reported},
		{"NuGet", "1.0.0-rc.1", "1.0.0-rc.01", NotEvaluated},
		{"NuGet", "1.0.0", "1.0.0.0.0", NotEvaluated},
		{"PyPI", "1.0", "1.0.0", Reported},
		{"PyPI", "1.0", "v1.0", Reported},
		{"PyPI", "1.0a1", "1.0.0-ALPHA.1", Reported},
		{"PyPI", "1.0rc0", "1.0c", Reported},
		{"PyPI", "1.0.post0", "1.0-r", Reported},
		{"PyPI", "1.0.post2", "1.0-2", Reported},
		{"PyPI", "1.0.dev0", "1.0-dev", Reported},
		{"PyPI", "1.0", "0!1.0", Reported},
		{"PyPI", "1.0", "1!1.0", NotReported},
		{"PyPI", "1.0+abc.1", "1.0+ABC-01", Reported},
		{"PyPI", "1.0", "1.0+abc", NotReported},
		{"PyPI", "1.0", "1.0.1", NotReported},
		{"PyPI", "01.0", " 1 ", Reported},
		{"PyPI", "1.0", "1.0-foo", NotEvaluated},
		{"Maven", "1.0.0", "1", Reported},
		{"Maven", "1.01", "1.1.0", Reported},
		{"Maven", "1.0", "1.0.1", NotReported},
		{"Maven", "1.0-final", "1.0", NotEvaluated},
		{"npm", "1.0.0", "1.0.0-" + strings.Repeat("a", maxVersionLen), NotEvaluated},
	}
	for _, tt := range tests {
		r, err := ParseRecord(rec(affected(tt.ecosystem, "p", `"versions":["`+tt.listed+`"]`)))
		if err != nil {
			t.Fatal(err)
		}
		e := r.Malware(time.Now())[0]
		if got := e.Check(tt.asked); got != tt.want {
			t.Errorf("%s listed %q, Check(%q) = %d, want %d", tt.ecosystem, tt.listed, tt.asked, got, tt.want)
		}
	}
}

func TestCheckGoRange(t *testing.T) {
	t.Parallel()
	r, err := ParseRecord(rec(affected("Go", "example.com/m", ranges("SEMVER", "introduced:1.0.0", "fixed:2.0.0"))))
	if err != nil {
		t.Fatal(err)
	}
	e := r.Malware(time.Now())[0]
	for version, want := range map[string]Status{"v1.5.0": Reported, "v2.0.0": NotReported, "1.5.0": Reported} {
		if got := e.Check(version); got != want {
			t.Errorf("Check(%q) = %d, want %d", version, got, want)
		}
	}
}
