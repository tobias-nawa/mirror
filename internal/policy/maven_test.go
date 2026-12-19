// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"testing"

	"github.com/tobias-nawa/mirror/internal/version"
)

func TestNormalizeMaven(t *testing.T) {
	for _, name := range []string{"junit:junit", "com.google.guava:guava", "org.apache.maven.plugins:maven-compiler-plugin",
		"commons-io:commons-io", "org.webjars.npm:angular__core", "com.Acme:Lib", "a:b.c", "a_b.c-d:e"} {
		if got, err := NormalizeMaven(name); err != nil || got != name {
			t.Errorf("NormalizeMaven(%q) = %q, %v, want itself", name, got, err)
		}
	}
	for _, bad := range []string{"", "junit", "junit/junit", ":junit", "junit:", "a:b:c", "a..b:c", ".a:b", "a.:b",
		"a:.b", "a:..", "a b:c", "a:b c", "a/b:c", "a:b/c", "a:b\\c", "a:b%2f", "a:\u00e9", "a:*"} {
		if got, err := NormalizeMaven(bad); err == nil {
			t.Errorf("NormalizeMaven(%q) = %q, want an error", bad, got)
		}
	}
}

func mavenType() TypeLayer {
	return TypeLayer{Kind: TypeWithCooldown, Normalize: NormalizeMaven, DenyKey: version.MavenKey,
		ExactKey: version.MavenExact}
}

// A Maven policy loads with the rules the core passes: entries name "<groupId>:<artifactId>", a prefix keeps its
// ":", and versions meet in their ComparableVersion key, so a deny entry for 1.0 blocks 1.0.0 and 1.0-GA.
func TestMavenPolicy(t *testing.T) {
	l, in := baseCase()
	l.Type = mavenType()
	l.Type.Deny = []Entry{{Package: "org.example:lib", Version: "1.0", Reason: "incident"}}
	l.Type.PrivateNamespaces = []string{"com.acme:*"}
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	in.Policy = p
	tests := []struct {
		pkg, version string
		want         Code
	}{
		{"org.example:lib", "1.0.0", CodeDenyList},
		{"org.example:lib", "1.0-GA", CodeDenyList},
		{"org.example:lib", "1.0.1", CodeOK},
		{"org.example:Lib", "1.0", CodeOK},
		{"com.acme:billing", "2.0", CodePrivateNamespace},
		{"com.acmex:billing", "2.0", CodeOK},
	}
	for _, tt := range tests {
		in.Version = published(tt.pkg, tt.version, "2018-09-09T00:00:00Z")
		if d := Decide(in); d.Code != tt.want {
			t.Errorf("Decide(%s %s) = %+v, want %s", tt.pkg, tt.version, d, tt.want)
		}
	}
	for _, entry := range []Entry{{Package: "com.acme.*", Reason: "r"}, {Package: "org.example:lib", Version: "1.0-SNAPSHOT",
		Reason: "r"}} {
		l.Type.Deny = []Entry{entry}
		if _, err := Merge(l); err == nil {
			t.Errorf("Merge took the deny entry %+v", entry)
		}
	}
}

// mavenSpellings pairs a version with another spelling that the repository publishes as a separate version. Each
// pair has one deny key; Maven calls the last three pairs different versions even so.
var mavenSpellings = []struct{ entry, other string }{
	{"1.0", "1.0.0"}, {"1.0", "1-ga"}, {"1.0", "1.0.0.RELEASE"}, {"1.0", "1.0-0"}, {"1.0", "1.0.FINAL"},
	{"1.0-RC1", "1.0-rc1"}, {"1.0-RC1", "1.0.0-cr-01"}, {"2-2", "2ga2"}, {"2-2", "2final2"}, {"1", "final1"},
}

// TestMavenExactEntries checks that an allow entry, an exemption, and a release name only the version as written:
// the other spelling is a separate upstream version with its own files, so it keeps its cooldown or, when the feed
// lists it, its malware block. A deny entry blocks both spellings.
func TestMavenExactEntries(t *testing.T) {
	const pkg, young, old = "org.example:lib", "2026-12-18T11:00:00Z", "2018-09-09T00:00:00Z"
	grant := func(v string) []Grant {
		return []Grant{{Package: pkg, Version: v, Owner: "o", Reason: "r", Expires: at("2026-12-31T00:00:00Z")}}
	}
	cases := []struct {
		name   string
		set    func(l *Layers, v string)
		listed bool
		when   string
		want   Code
	}{
		{"allow", func(l *Layers, v string) { l.Mirror.Allow = []Entry{{Package: pkg, Version: v, Reason: "r"}} },
			false, young, CodeAllowList},
		{"exemption", func(l *Layers, v string) { l.Mirror.Exemptions = grant(v) }, false, young, CodeExemption},
		{"release", func(l *Layers, v string) {
			l.Global.AllowMalwareRelease = true
			l.Mirror.MalwareReleases = grant(v)
		}, true, old, CodeMalwareRelease},
	}
	for _, c := range cases {
		for _, s := range mavenSpellings {
			l, in := baseCase()
			l.Type = mavenType()
			c.set(&l, s.entry)
			p, err := Merge(l)
			if err != nil {
				t.Fatal(err)
			}
			in.Policy = p
			if c.listed {
				in.Feed = listed()
			}
			in.Version = published(pkg, s.entry, c.when)
			if d := Decide(in); d.Code != c.want {
				t.Errorf("%s %s: Decide(%s) = %+v, want %s", c.name, s.entry, s.entry, d, c.want)
			}
			in.Version.Version = s.other
			if d := Decide(in); d.Action == ActionServe {
				t.Errorf("%s %s serves %s: %+v", c.name, s.entry, s.other, d)
			}
		}
	}
	for _, s := range mavenSpellings {
		l, in := baseCase()
		l.Type = mavenType()
		l.Mirror.Deny = []Entry{{Package: pkg, Version: s.entry, Reason: "r"}}
		p, err := Merge(l)
		if err != nil {
			t.Fatal(err)
		}
		in.Policy = p
		in.Version = published(pkg, s.other, old)
		if d := Decide(in); d.Code != CodeDenyList {
			t.Errorf("deny %s: Decide(%s) = %+v, want %s", s.entry, s.other, d, CodeDenyList)
		}
	}
}
