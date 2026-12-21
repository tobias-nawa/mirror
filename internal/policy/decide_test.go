// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/version"
)

// baseCase is example 1 of the policy model: next 16.5.2 on npm-main, published 2 days 17 hours ago.
func baseCase() (Layers, Input) {
	in := Input{
		Now:          exampleNow,
		Confirmation: selfConfirmed,
		Feed:         Feed{Status: FeedNotListed, ReadAt: exampleFeedAt},
		Version:      published("next", "16.5.2", "2026-12-15T18:55:01Z"),
	}
	return exampleLayers("npm-main"), in
}

// The time example 1 leaves the cooldown.
var nextUntil = at("2026-12-18T18:55:01Z")

// decideCase changes the base case and names the decision it must give.
type decideCase struct {
	name   string
	layers func(*Layers)
	input  func(*Input)
	want   Decision
}

func runDecideCases(t *testing.T, cases []decideCase) {
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := decideWith(t, tt.layers, tt.input)
			if got != tt.want {
				t.Errorf("Decide = %+v, want %+v", got, tt.want)
			}
			checkAgainstTable(t, got)
		})
	}
}

const second = time.Second

var (
	cooldownBlock = Decision{Action: ActionBlock, Code: CodeCooldownActive, Check: 9, Until: nextUntil}
	malwareBlock  = Decision{Action: ActionBlock, Code: CodeMalware, Check: 3, Quarantine: true}
	release       = Grant{Package: "next", Version: "16.5.2", Owner: "sec", Reason: "r", Expires: exampleNow}
)

// ageCases are the boundaries of checks 2 and 6 to 9 and the inheritance of the cooldown.
var ageCases = []decideCase{
	{name: "age equals the cooldown", input: func(in *Input) { in.Now = nextUntil }, want: serve(CodeOK, 9)},
	{name: "one second below the cooldown", input: func(in *Input) { in.Now = nextUntil.Add(-second) },
		want: cooldownBlock},
	{name: "one nanosecond below the cooldown", input: func(in *Input) { in.Now = nextUntil.Add(-1) },
		want: cooldownBlock},
	{name: "publish time in the future", input: func(in *Input) { in.Version.Published = exampleNow.Add(second) },
		want: Decision{Action: ActionBlock, Code: CodeCooldownActive, Check: 9,
			Until: exampleNow.Add(second).Add(DefaultCooldown)}},
	{name: "publish time not known", input: func(in *Input) { in.Version.PublishedKnown = false },
		want: block(CodePublishTimeMissing, 8)},
	{name: "publish time known but zero", input: func(in *Input) { in.Version.Published = time.Time{} },
		want: block(CodePublishTimeMissing, 8)},
	{name: "exemption expires now", layers: exemption("next", "16.5.2", "2026-12-18T12:00:00Z"),
		want: cooldownBlock},
	{name: "exemption expires in one second", layers: exemption("next", "16.5.2", "2026-12-18T12:00:01Z"),
		want: serve(CodeExemption, 7)},
	{name: "exemption for another version", layers: exemption("next", "16.5.1", "2026-12-22T00:00:00Z"),
		want: cooldownBlock},
	{name: "exemption lifts a missing publish time", layers: exemption("next", "16.5.2", "2026-12-22T00:00:00Z"),
		input: func(in *Input) { in.Version.PublishedKnown = false }, want: serve(CodeExemption, 7)},
	{name: "allow entry for the exact version", layers: func(l *Layers) {
		l.Mirror.Allow = []Entry{{Package: "next", Version: "16.5.2", Reason: "r"}}
	}, want: serve(CodeAllowList, 6)},
	{name: "allow entry for another version", layers: func(l *Layers) {
		l.Mirror.Allow = []Entry{{Package: "next", Version: "16.5.1", Reason: "r"}}
	}, want: cooldownBlock},
	{name: "deny entry of the mirror wins over the allow entry", layers: func(l *Layers) {
		l.Mirror.Allow = []Entry{{Package: "next", Reason: "r"}}
		l.Mirror.Deny = []Entry{{Package: "nex*", Reason: "incident"}}
	}, want: block(CodeDenyList, 2)},
	{name: "deny entry for every version", layers: func(l *Layers) {
		l.Type.Deny = []Entry{{Package: "next", Reason: "incident"}}
	}, want: block(CodeDenyList, 2)},
	{name: "cooldown 0 on an npm mirror ends after check 5", layers: func(l *Layers) {
		l.Mirror.Cooldown = new(time.Duration)
	}, input: func(in *Input) { in.Version.PublishedKnown = false }, want: serve(CodeOK, 5)},
	{name: "cooldown 0 on a Go mirror ends after check 4", layers: func(l *Layers) {
		l.Type = goType()
		l.Type.Cooldown = new(time.Duration)
	}, input: func(in *Input) { in.Version.Version = "v16.5.2" }, want: serve(CodeOK, 4)},
	{name: "package cooldown shorter than the mirror", layers: func(l *Layers) {
		l.Mirror.Cooldown = days(7)
		l.Packages = []PackageLayer{{Package: "next", Cooldown: days(2)}}
	}, want: serve(CodeOK, 9)},
	{name: "package cooldown of another package", layers: func(l *Layers) {
		l.Packages = []PackageLayer{{Package: "react", Cooldown: days(2)}}
	}, want: cooldownBlock},
	{name: "package type cooldown under the mirror", layers: func(l *Layers) { l.Type.Cooldown = days(1) },
		want: serve(CodeOK, 9)},
	{name: "mirror cooldown over the package type", layers: func(l *Layers) {
		l.Type.Cooldown = days(1)
		l.Mirror.Cooldown = days(3)
	}, want: cooldownBlock},
}

// walkCases are the boundaries of checks 3 to 5.
var walkCases = []decideCase{
	{name: "install script flagged with flag", layers: func(l *Layers) { l.Mirror.InstallScripts = ScriptsFlag },
		input: func(in *Input) { in.Version.InstallScript = true }, want: cooldownBlock},
	{name: "mirror cannot go back to flag", layers: func(l *Layers) {
		l.Type.InstallScripts = ScriptsBlock
		l.Mirror.InstallScripts = ScriptsFlag
	}, input: func(in *Input) { in.Version.InstallScript = true }, want: block(CodeInstallScript, 5)},
	{name: "install script check is npm only", layers: func(l *Layers) {
		l.Type = goType()
	}, input: func(in *Input) {
		in.Version.Version = "v16.5.2"
		in.Version.InstallScript = true
	}, want: cooldownBlock},
	{name: "hash missing", input: func(in *Input) { in.Version.Hash = HashMissing }, want: block(CodeHashMissing, 4)},
	{name: "hash missing comes before an external source", input: func(in *Input) {
		in.Version.Hash = HashMissing
		in.Version.ExternalSources = true
	}, want: block(CodeHashMissing, 4)},
	{name: "hash seen first", input: func(in *Input) { in.Version.Hash = HashFirstSeen }, want: cooldownBlock},
	{name: "release expires now", layers: func(l *Layers) {
		l.Global.AllowMalwareRelease = true
		l.Mirror.MalwareReleases = []Grant{release}
	}, input: func(in *Input) { in.Feed.Status = FeedListed },
		want: malwareBlock},
	{name: "release while releases are off", layers: func(l *Layers) {
		r := release
		r.Expires = exampleNow.Add(time.Hour)
		l.Mirror.MalwareReleases = []Grant{r}
	}, input: func(in *Input) { in.Feed.Status = FeedListed },
		want: malwareBlock},
	{name: "released version still waits for the cooldown", layers: func(l *Layers) {
		r := release
		r.Expires = exampleNow.Add(time.Hour)
		l.Global.AllowMalwareRelease = true
		l.Mirror.MalwareReleases = []Grant{r}
	}, input: func(in *Input) { in.Feed.Status = FeedListed }, want: cooldownBlock},
	{name: "released version with old feed data", layers: func(l *Layers) {
		r := release
		r.Expires = exampleNow.Add(time.Hour)
		l.Global.AllowMalwareRelease = true
		l.Mirror.MalwareReleases = []Grant{r}
	}, input: func(in *Input) {
		in.Feed = Feed{Status: FeedListed, ReadAt: exampleNow.Add(-DefaultFeedMaxAge - second)}
	}, want: block(CodeFeedUnavailable, 3)},
	{name: "listed version with old feed data", input: func(in *Input) {
		in.Feed = Feed{Status: FeedListed, ReadAt: exampleNow.Add(-DefaultFeedMaxAge - second)}
	}, want: malwareBlock},
	{name: "feed age equals the maximum", input: func(in *Input) {
		in.Feed.ReadAt = exampleNow.Add(-DefaultFeedMaxAge)
	}, want: cooldownBlock},
	{name: "feed age above the maximum", input: func(in *Input) {
		in.Feed.ReadAt = exampleNow.Add(-DefaultFeedMaxAge - 1)
	}, want: block(CodeFeedUnavailable, 3)},
	{name: "feed read in the future", input: func(in *Input) { in.Feed.ReadAt = exampleNow.Add(second) },
		want: block(CodeFeedUnavailable, 3)},
	{name: "feed state unknown", input: func(in *Input) { in.Feed.Status = FeedUnknown },
		want: block(CodeFeedUnavailable, 3)},
	{name: "feed state out of range", input: func(in *Input) { in.Feed.Status = FeedListed + 1 },
		want: block(CodeFeedUnavailable, 3)},
}

// externalCases are the external source check of check 5 (decision 0044).
var externalCases = []decideCase{
	{name: "external source blocks by default", input: externalSource, want: block(CodeExternalSource, 5)},
	{name: "no external source", want: cooldownBlock},
	{name: "the mirror allows external sources", layers: allowExternal, input: externalSource,
		want: cooldownBlock},
	{name: "an exemption does not lift it", layers: exemption("next", "16.5.2", "2026-12-22T00:00:00Z"),
		input: externalSource, want: block(CodeExternalSource, 5)},
	{name: "an allow entry does not lift it", layers: func(l *Layers) {
		l.Type.Allow = []Entry{{Package: "next", Reason: "r"}}
		l.Mirror.Allow = []Entry{{Package: "next", Version: "16.5.2", Reason: "r"}}
	}, input: externalSource, want: block(CodeExternalSource, 5)},
	{name: "dry run does not lift it", layers: func(l *Layers) {
		l.Mirror.DryRun = &DryRun{On: true, Never: true, Reason: "r"}
	}, input: externalSource, want: block(CodeExternalSource, 5)},
	{name: "a release does not lift it", layers: func(l *Layers) {
		r := release
		r.Expires = exampleNow.Add(time.Hour)
		l.Global.AllowMalwareRelease = true
		l.Mirror.MalwareReleases = []Grant{r}
	}, input: func(in *Input) {
		externalSource(in)
		in.Feed.Status = FeedListed
	}, want: block(CodeExternalSource, 5)},
	{name: "cooldown 0 does not lift it", layers: func(l *Layers) { l.Mirror.Cooldown = new(time.Duration) },
		input: externalSource, want: block(CodeExternalSource, 5)},
	{name: "install script block comes first", layers: func(l *Layers) {
		l.Mirror.InstallScripts = ScriptsBlock
	}, input: func(in *Input) {
		externalSource(in)
		in.Version.InstallScript = true
	}, want: block(CodeInstallScript, 5)},
	{name: "allowed external source with a blocked install script", layers: func(l *Layers) {
		allowExternal(l)
		l.Mirror.InstallScripts = ScriptsBlock
	}, input: func(in *Input) {
		externalSource(in)
		in.Version.InstallScript = true
	}, want: block(CodeInstallScript, 5)},
	{name: "Cargo blocks", layers: func(l *Layers) { l.Type = cargoType() }, input: externalSource,
		want: block(CodeExternalSource, 5)},
	{name: "Cargo mirror allows", layers: func(l *Layers) {
		l.Type = cargoType()
		allowExternal(l)
	}, input: externalSource, want: cooldownBlock},
	{name: "cooldown 0 on a Cargo mirror ends after check 5", layers: func(l *Layers) {
		l.Type = cargoType()
		l.Mirror.Cooldown = new(time.Duration)
	}, want: serve(CodeOK, 5)},
	{name: "the fact blocks on a Go mirror too", layers: func(l *Layers) { l.Type = goType() }, input: func(in *Input) {
		externalSource(in)
		in.Version.Version = "v16.5.2"
	}, want: block(CodeExternalSource, 5)},
}

func externalSource(in *Input) { in.Version.ExternalSources = true }

func allowExternal(l *Layers) {
	l.Mirror.AllowExternalSources = &Opening{Reason: "our tools depend on a pinned git commit", Owner: "alice"}
}

func cargoType() TypeLayer {
	return TypeLayer{Kind: TypeCargo, Normalize: NormalizeCargo, DenyKey: version.SemVerKey, ExactKey: version.SemVerKey}
}

func TestDecideExternalSources(t *testing.T) { runDecideCases(t, externalCases) }

func TestDecideAge(t *testing.T) { runDecideCases(t, ageCases) }

func TestDecideWalk(t *testing.T) { runDecideCases(t, walkCases) }

// decideWith decides the base case after the changes to its layers and its input.
func decideWith(t *testing.T, layers func(*Layers), input func(*Input)) Decision {
	t.Helper()
	l, in := baseCase()
	if layers != nil {
		layers(&l)
	}
	p, err := Merge(l)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	in.Policy = p
	if input != nil {
		input(&in)
	}
	return Decide(in)
}

func TestDecideDryRun(t *testing.T) {
	trial := func(until string) func(*Layers) {
		return func(l *Layers) { l.Mirror.DryRun = &DryRun{On: true, Until: at(until)} }
	}
	dryCooldown := Decision{Action: ActionServe, Code: CodeDryRun, Check: 9, Until: nextUntil,
		WouldBlock: CodeCooldownActive}
	tests := []decideCase{
		{name: "cooldown", layers: trial("2026-12-31T00:00:00Z"), want: dryCooldown},
		{name: "publish time missing", layers: trial("2026-12-31T00:00:00Z"),
			input: func(in *Input) { in.Version.PublishedKnown = false },
			want:  Decision{Action: ActionServe, Code: CodeDryRun, Check: 8, WouldBlock: CodePublishTimeMissing}},
		{name: "end time is now", layers: trial("2026-12-18T12:00:00Z"), want: cooldownBlock},
		{name: "end time in one second", layers: trial("2026-12-18T12:00:01Z"), want: dryCooldown},
		{name: "never, with a reason", layers: func(l *Layers) {
			l.Type.DryRun = &DryRun{On: true, Never: true, Reason: "measure first"}
		}, want: dryCooldown},
		{name: "mirror off over package type on", layers: func(l *Layers) {
			l.Type.DryRun = &DryRun{On: true, Never: true, Reason: "measure first"}
			l.Mirror.DryRun = &DryRun{}
		}, want: cooldownBlock},
		{name: "set on no level", layers: func(l *Layers) { l.Global.DryRun = nil }, want: cooldownBlock},
		{name: "global on", layers: func(l *Layers) {
			l.Global.DryRun = &DryRun{On: true, Until: at("2026-12-31T00:00:00Z")}
		}, want: dryCooldown},
		{name: "age at the cooldown", layers: trial("2026-12-31T00:00:00Z"),
			input: func(in *Input) { in.Now = nextUntil }, want: serve(CodeOK, 9)},
		{name: "deny list stays a block", layers: func(l *Layers) {
			trial("2026-12-31T00:00:00Z")(l)
			l.Mirror.Deny = []Entry{{Package: "next", Reason: "incident"}}
		}, want: block(CodeDenyList, 2)},
		{name: "hash missing stays a block", layers: trial("2026-12-31T00:00:00Z"),
			input: func(in *Input) { in.Version.Hash = HashMissing }, want: block(CodeHashMissing, 4)},
		{name: "feed unavailable stays a block", layers: trial("2026-12-31T00:00:00Z"),
			input: func(in *Input) { in.Feed = Feed{} }, want: block(CodeFeedUnavailable, 3)},
		{name: "released version keeps the audit code", layers: func(l *Layers) {
			trial("2026-12-31T00:00:00Z")(l)
			l.Global.AllowMalwareRelease = true
			l.Mirror.MalwareReleases = []Grant{{Package: "next", Version: "16.5.2", Owner: "o", Reason: "r",
				Expires: at("2026-12-20T00:00:00Z")}}
		}, input: func(in *Input) { in.Feed.Status = FeedListed },
			want: Decision{Action: ActionServe, Code: CodeMalwareRelease, Check: 9, Until: nextUntil,
				WouldBlock: CodeCooldownActive}},
	}
	runDecideCases(t, tests)
}

func TestDecideCheckZero(t *testing.T) {
	noQuorum := Decision{Action: ActionNone, Code: CodeNoQuorum}
	unavailable := block(CodePolicyUnavailable, 0)
	tests := []decideCase{
		{name: "no confirmation", input: func(in *Input) { in.Confirmation = Confirmation{} }, want: noQuorum},
		{name: "confirmation at the maximum age", input: func(in *Input) {
			in.Confirmation.Age = DefaultConfirmationMaxAge
		}, want: cooldownBlock},
		{name: "confirmation above the maximum age", input: func(in *Input) {
			in.Confirmation.Age = DefaultConfirmationMaxAge + 1
		}, want: noQuorum},
		{name: "confirmation with a negative age", input: func(in *Input) { in.Confirmation.Age = -1 }, want: noQuorum},
		{name: "no quorum comes before the policy", input: func(in *Input) {
			in.Confirmation = Confirmation{}
			in.Policy = nil
		}, want: noQuorum},
		{name: "no policy", input: func(in *Input) { in.Policy = nil }, want: unavailable},
		{name: "policy not from Merge", input: func(in *Input) { in.Policy = &Policy{} }, want: unavailable},
		{name: "no current time", input: func(in *Input) { in.Now = time.Time{} }, want: unavailable},
		{name: "no package name", input: func(in *Input) { in.Version.Package = "" }, want: unavailable},
		{name: "no version", input: func(in *Input) { in.Version.Version = "" }, want: unavailable},
		{name: "hash state unknown", input: func(in *Input) { in.Version.Hash = HashUnknown }, want: unavailable},
		{name: "hash state out of range", input: func(in *Input) { in.Version.Hash = HashFirstSeen + 1 },
			want: unavailable},
		{name: "unknown hash state on a private name", input: func(in *Input) {
			in.Version.Package = "@acme/billing-client"
			in.Version.Hash = HashUnknown
		}, want: block(CodePrivateNamespace, 1)},
		{name: "stale confirmation without a policy", input: func(in *Input) {
			in.Confirmation.Age = time.Hour
			in.Policy = nil
		}, want: noQuorum},
		{name: "negative confirmation limit", input: func(in *Input) { in.Confirmation.MaxAge = -1 }, want: noQuorum},
		{name: "confirmation limit 0 with age 0", input: func(in *Input) { in.Confirmation.MaxAge = 0 },
			want: cooldownBlock},
		{name: "not an npm name", input: func(in *Input) { in.Version.Package = "_next" }, want: unavailable},
		{name: "name with a space", input: func(in *Input) { in.Version.Package = "next " }, want: unavailable},
		{name: "name with a star", input: func(in *Input) { in.Version.Package = "next*" }, want: unavailable},
	}
	runDecideCases(t, tests)
}

func TestDecidePrivateNamespaces(t *testing.T) {
	tests := []struct {
		name       string
		namespaces []string
		served     []string
		pkg        string
		want       Code
	}{
		{name: "in the namespace", namespaces: []string{"@acme/*"}, pkg: "@acme/x", want: CodePrivateNamespace},
		{name: "outside the namespace", namespaces: []string{"@acme/*"}, pkg: "@acmex/x", want: CodeCooldownActive},
		{name: "exact name", namespaces: []string{"internal-lib"}, pkg: "internal-lib", want: CodePrivateNamespace},
		{name: "exact name is not a prefix", namespaces: []string{"internal-lib"}, pkg: "internal-lib2",
			want: CodeCooldownActive},
		{name: "served here", namespaces: []string{"@acme/*"}, served: []string{"@acme/*"}, pkg: "@acme/x",
			want: CodeCooldownActive},
		{name: "served namespace must be named exactly", namespaces: []string{"@acme/*"}, served: []string{"@acme/x"},
			pkg: "@acme/x", want: CodePrivateNamespace},
		{name: "two namespaces, one served", namespaces: []string{"@acme/*", "@acme/billing-*"},
			served: []string{"@acme/*"}, pkg: "@acme/billing-client", want: CodePrivateNamespace},
		{name: "two namespaces, both served", namespaces: []string{"@acme/*", "@acme/billing-*"},
			served: []string{"@acme/billing-*", "@acme/*"}, pkg: "@acme/billing-client", want: CodeCooldownActive},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decideWith(t, func(l *Layers) {
				l.Type.PrivateNamespaces = tt.namespaces
				l.Mirror.ServePrivateNamespaces = tt.served
			}, func(in *Input) { in.Version.Package = tt.pkg })
			if got.Code != tt.want {
				t.Errorf("Decide = %+v, want code %q", got, tt.want)
			}
		})
	}
}

// TestTagCooldown: an OCI mirror has the cooldown of its levels for a moved tag, a package level wins, dry run
// turns it off, and no other type has one (decision 0081). Example 17 checks that the walk of an OCI image still
// ends after check 4 under the cooldown.
func TestTagCooldown(t *testing.T) {
	l := exampleLayers("oci-main")
	l.Mirror.Cooldown = days(5)
	l.Packages = []PackageLayer{{Package: "library/alpine", Cooldown: days(9)}}
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.TagCooldown("pause", exampleNow); got != *days(5) {
		t.Errorf("mirror level: %v", got)
	}
	if got := p.TagCooldown("library/alpine", exampleNow); got != *days(9) {
		t.Errorf("package level: %v", got)
	}
	l.Mirror.DryRun = &DryRun{On: true, Until: exampleNow.Add(time.Hour)}
	if p, err = Merge(l); err != nil || p.TagCooldown("pause", exampleNow) != 0 {
		t.Errorf("dry run: %v", err)
	}
	npm, err := Merge(exampleLayers("npm-main"))
	if err != nil || npm.TagCooldown("left-pad", exampleNow) != 0 {
		t.Errorf("npm: %v", err)
	}
}

// TestTagExempt: an exemption on a digest of an OCI mirror accepts a move until it expires, an exemption on a tag
// accepts none, and no other type has one.
func TestTagExempt(t *testing.T) {
	l := exampleLayers("oci-main")
	digest := "sha256:" + strings.Repeat("a", 64)
	l.Mirror.Exemptions = []Grant{{Package: "library/alpine", Version: digest, Owner: "alice", Reason: "fix",
		Expires: exampleNow.Add(time.Hour)}, {Package: "library/alpine", Version: "3", Owner: "alice",
		Reason: "a tag", Expires: exampleNow.Add(time.Hour)}}
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	if !p.TagExempt("library/alpine", digest, exampleNow) || p.TagExempt("library/alpine", "3", exampleNow) ||
		p.TagExempt("library/alpine", digest, exampleNow.Add(time.Hour)) || p.DryRunActive(exampleNow) {
		t.Error("the exemption on the digest")
	}
	npm, err := Merge(exampleLayers("npm-main"))
	if err != nil || npm.TagExempt("left-pad", "1.0.0", exampleNow) {
		t.Errorf("npm: %v", err)
	}
}
