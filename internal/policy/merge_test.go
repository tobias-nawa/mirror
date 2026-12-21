// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"testing"
	"time"
)

var (
	negative = -time.Hour
	fraction = 1500 * time.Millisecond
)

// grant returns one valid grant after the change.
func grant(change func(*Grant)) []Grant {
	g := Grant{Package: "next", Version: "16.5.2", Owner: "o", Reason: "r", Expires: at("2026-12-31T00:00:00Z")}
	change(&g)
	return []Grant{g}
}

// mergeRejectCases change the layers of npm-main into a policy that Merge must refuse.
var mergeRejectCases = []struct {
	name   string
	change func(*Layers)
	want   error
}{
	{"no global cooldown", func(l *Layers) { l.Global.Cooldown = nil }, errNoGlobalCooldown},
	{"unknown package type", func(l *Layers) { l.Type.Kind = TypeUnknown }, errUnknownType},
	{"package type out of range", func(l *Layers) { l.Type.Kind = TypeOCI + 1 }, errUnknownType},
	{"negative feed age", func(l *Layers) { l.Global.FeedMaxAge = -1 }, errNegative},
	{"negative global cooldown", func(l *Layers) { l.Global.Cooldown = &negative }, errNegative},
	{"negative mirror cooldown", func(l *Layers) { l.Mirror.Cooldown = &negative }, errNegative},
	{"cooldown with a fraction", func(l *Layers) { l.Type.Cooldown = &fraction }, errFraction},
	{"cooldown on an apt type", func(l *Layers) {
		l.Type = aptType()
		l.Type.Cooldown = days(1)
	}, errNoCooldownType},
	{"cooldown on an apt mirror", func(l *Layers) {
		l.Type = aptType()
		l.Mirror.Cooldown = days(1)
	}, errNoCooldownType},
	{"cooldown on an apt package", func(l *Layers) {
		l.Type = aptType()
		l.Packages = []PackageLayer{{Package: "pause", Cooldown: days(1)}}
	}, errNoCooldownType},
	{"dry run without an end", func(l *Layers) { l.Mirror.DryRun = &DryRun{On: true} }, errNoEnd},
	{"dry run never without a reason", func(l *Layers) {
		l.Type.DryRun = &DryRun{On: true, Never: true, Reason: " "}
	}, errNeverReason},
	{"dry run with both ends", func(l *Layers) {
		l.Global.DryRun = &DryRun{On: true, Never: true, Reason: "r", Until: exampleNow}
	}, errBothEnds},
	{"install scripts out of range", func(l *Layers) { l.Mirror.InstallScripts = ScriptsBlock + 1 },
		errScriptsValue},
	{"install scripts on a Go type", func(l *Layers) {
		l.Type = goType()
		l.Type.InstallScripts = ScriptsBlock
	}, errScriptsType},
	{"external sources on a Go type", func(l *Layers) {
		l.Type = goType()
		l.Mirror.AllowExternalSources = &Opening{Reason: "r", Owner: "o"}
	}, errExternalType},
	{"external sources on an OCI type", func(l *Layers) {
		l.Type = ociType()
		l.Mirror.AllowExternalSources = &Opening{Reason: "r", Owner: "o"}
	}, errExternalType},
	{"external sources without an owner", func(l *Layers) {
		l.Mirror.AllowExternalSources = &Opening{Reason: "r", Owner: " "}
	}, errEmptyField},
	{"external sources without a reason", func(l *Layers) {
		l.Mirror.AllowExternalSources = &Opening{Owner: "o"}
	}, errEmptyField},
	{"deny entry without a reason", func(l *Layers) { l.Mirror.Deny = []Entry{{Package: "x"}} }, errEmptyField},
	{"deny entry without a name", func(l *Layers) { l.Type.Deny = []Entry{{Reason: "r"}} }, errNPMName},
	{"Go deny entry without a name", func(l *Layers) {
		l.Type = goType()
		l.Type.Deny = []Entry{{Reason: "r"}}
	}, errEmptyName},
	{"deny prefix with a version", func(l *Layers) {
		l.Mirror.Deny = []Entry{{Package: "x*", Version: "1.0.0", Reason: "r"}}
	}, errPrefixVersion},
	{"deny star inside the name", func(l *Layers) { l.Mirror.Deny = []Entry{{Package: "x*y", Reason: "r"}} },
		errStar},
	{"deny version range", func(l *Layers) {
		l.Mirror.Deny = []Entry{{Package: "x", Version: "1.*", Reason: "r"}}
	}, errVersionStar},
	{"allow prefix", func(l *Layers) { l.Mirror.Allow = []Entry{{Package: "x*", Reason: "r"}} }, errPrefix},
	{"exemption without a version", func(l *Layers) {
		l.Mirror.Exemptions = grant(func(g *Grant) { g.Version = "" })
	}, errEmptyVersion},
	{"exemption with a version range", func(l *Layers) {
		l.Mirror.Exemptions = grant(func(g *Grant) { g.Version = "16.*" })
	}, errVersionStar},
	{"exemption for a prefix", func(l *Layers) {
		l.Mirror.Exemptions = grant(func(g *Grant) { g.Package = "ne*" })
	}, errPrefix},
	{"exemption without an owner", func(l *Layers) {
		l.Mirror.Exemptions = grant(func(g *Grant) { g.Owner = "" })
	}, errEmptyField},
	{"exemption without an expiry", func(l *Layers) {
		l.Mirror.Exemptions = grant(func(g *Grant) { g.Expires = time.Time{} })
	}, errNoExpiry},
	{"release without a reason", func(l *Layers) {
		l.Mirror.MalwareReleases = grant(func(g *Grant) { g.Reason = "" })
	}, errEmptyField},
	{"release for a package", func(l *Layers) {
		l.Mirror.MalwareReleases = grant(func(g *Grant) { g.Package = "" })
	}, errNPMName},
	{"private namespace empty", func(l *Layers) { l.Type.PrivateNamespaces = []string{""} }, errNPMName},
	{"served namespace with a star inside", func(l *Layers) {
		l.Mirror.ServePrivateNamespaces = []string{"a*b"}
	}, errStar},
	{"package named twice", func(l *Layers) {
		l.Packages = []PackageLayer{{Package: "next", Cooldown: days(1)}, {Package: "next", Cooldown: days(5)}}
	}, errDuplicate},
	{"package prefix", func(l *Layers) { l.Packages = []PackageLayer{{Package: "ne*", Cooldown: days(1)}} },
		errPrefix},
	{"package cooldown negative", func(l *Layers) {
		l.Packages = []PackageLayer{{Package: "next", Cooldown: &negative}}
	}, errNegative},
}

func TestMergeRejects(t *testing.T) {
	for _, tt := range mergeRejectCases {
		t.Run(tt.name, func(t *testing.T) {
			l := exampleLayers("npm-main")
			tt.change(&l)
			p, err := Merge(l)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Merge error = %v, want %v", err, tt.want)
			}
			if p != nil {
				t.Errorf("Merge returned a policy with the error %v", err)
			}
			_, in := baseCase()
			in.Policy = p
			if got := Decide(in); got != block(CodePolicyUnavailable, 0) {
				t.Errorf("Decide without a policy = %+v, want policy-unavailable", got)
			}
		})
	}
}

func TestMergeCopiesTheEntries(t *testing.T) {
	l := exampleLayers("npm-main")
	l.Mirror.Deny = []Entry{{Package: "next", Reason: "incident"}}
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	l.Mirror.Deny[0].Package = "other"
	_, in := baseCase()
	in.Policy = p
	if got := Decide(in); got.Code != CodeDenyList {
		t.Errorf("a change of the layers after Merge changed the decision to %+v", got)
	}
}

func TestDefaultGlobal(t *testing.T) {
	g := DefaultGlobal()
	if *g.Cooldown != 72*time.Hour || g.FeedMaxAge != 24*time.Hour ||
		g.AllowMalwareRelease || g.DryRun == nil || g.DryRun.On {
		t.Errorf("DefaultGlobal = %+v, want the values of the security defaults", g)
	}
}

// aptType is a package type without a cooldown, as the Linux distribution packages are (decision 0005).
func aptType() TypeLayer {
	t := ociType()
	t.Kind = TypeWithoutCooldown
	return t
}
